import { describe, expect, test } from "bun:test"
import { type Hex, hashMessage } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import fixture from "../test/fixtures/conformance-vectors.json"
import { createSignatureBaseMinimal } from "./lib/engine/createSignatureBase"
import {
  parseSignatureHeader,
  parseSignatureInputHeader
} from "./lib/engine/createSignatureInput"
import { createUniversalAccountVerifier } from "./lib/universalAccountVerification"
import { base64Decode, bytesToHex } from "./lib/utilities"
import { signRequest } from "./sign"
import { BoundedMemoryNonceStore } from "./stores"
import type { NonceStore, VerifyPolicy } from "./types"
import { verifyRequest } from "./verify"

const vector = fixture.vectors[0]
if (vector?.requestSignature === undefined) {
  throw new Error("Direct vector is missing.")
}

const fixtureHeaders = (
  headers: (typeof fixture.vectors)[number]["request"]["headers"]
) => {
  const result = new Headers()
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined) result.set(name, value)
  }
  return result
}

const vectorRequest = (url = vector.request.url) =>
  new Request(url, {
    body: vector.request.body,
    headers: fixtureHeaders(vector.request.headers),
    method: vector.request.method
  })

const universalNoCodeVerify = createUniversalAccountVerifier({
  getCode: async () => "0x" as const,
  verifySmartAccount: async () => false
})

const verifyDirect = (
  request: Request,
  nonceStore: NonceStore = new BoundedMemoryNonceStore(),
  policy: VerifyPolicy = {}
) =>
  verifyRequest({
    request,
    nonceStore,
    policy: {
      clockSkewSec: 30,
      now: () => 1_700_000_001,
      disableDelegatedSignatures: true,
      ...policy
    },
    verifyMessage: universalNoCodeVerify
  })

test("verifies the updated direct conformance vector", async () => {
  const request = vectorRequest()
  const candidate = parseSignatureInputHeader(
    vector.request.headers["signature-input"]
  )[0]
  if (candidate === undefined) throw new Error("Direct candidate is missing.")
  const base = createSignatureBaseMinimal({
    request,
    components: candidate.components,
    signatureParamsValue: candidate.signatureParamsValue
  })
  expect(new TextDecoder().decode(base)).toBe(
    vector.requestSignature.signatureBase
  )
  expect(hashMessage({ raw: bytesToHex(base) })).toBe(
    vector.requestSignature.eip191Hash as Hex
  )
  const signature = parseSignatureHeader(vector.request.headers.signature).get(
    candidate.label
  )
  expect(bytesToHex(base64Decode(signature ?? "") ?? new Uint8Array())).toBe(
    vector.requestSignature.signature as Hex
  )

  const result = await verifyDirect(request)
  expect(result).toMatchObject({
    ok: true,
    delegated: false,
    principal: { address: vector.expected.principal, chainId: 1 },
    signer: { address: vector.expected.signer, chainId: 1 },
    binding: "request-bound"
  })
})

describe("direct conformance classifications", () => {
  test("ignores foreign non-Byte-Sequence Signature members", async () => {
    const request = vectorRequest()
    const headers = new Headers(request.headers)
    headers.set("signature", `${headers.get("signature")}, cdn="not-bytes"`)

    expect((await verifyDirect(new Request(request, { headers }))).ok).toBe(
      true
    )
  })

  test("scopes SF-valid non-Byte-Sequence members to their candidates", async () => {
    const signatureInput = vector.request.headers["signature-input"]
    const signature = vector.request.headers.signature
    const memberValue = signatureInput.slice(signatureInput.indexOf("=") + 1)
    const invalidMembers = [
      'request="not-bytes"',
      "request=cdn",
      "request=::",
      "request=:AA==:;vendor"
    ]

    for (const invalidMember of invalidMembers) {
      const request = vectorRequest()
      const headers = new Headers(request.headers)
      headers.set("signature", invalidMember)
      expect(await verifyDirect(new Request(request, { headers }))).toEqual({
        ok: false,
        reason: "signature_input_invalid"
      })
    }

    const request = vectorRequest()
    const headers = new Headers(request.headers)
    headers.set("signature-input", `first=${memberValue}, ${signatureInput}`)
    headers.set("signature", `first="not-bytes", ${signature}`)
    expect((await verifyDirect(new Request(request, { headers }))).ok).toBe(
      true
    )
  })

  test("atomically admits exactly one concurrent submission", async () => {
    const store = new BoundedMemoryNonceStore()
    const results = await Promise.all(
      Array.from({ length: 16 }, () => verifyDirect(vectorRequest(), store))
    )
    expect(results.filter(({ ok }) => ok)).toHaveLength(1)
    expect(
      results.filter((result) => !result.ok && result.reason === "nonce_reused")
    ).toHaveLength(15)
  })

  test("rejects a sequential second submission as nonce_reused", async () => {
    const store = new BoundedMemoryNonceStore()
    expect((await verifyDirect(vectorRequest(), store)).ok).toBe(true)
    expect(await verifyDirect(vectorRequest(), store)).toEqual({
      ok: false,
      reason: "nonce_reused"
    })
  })

  test("classifies direct-profile local policy failures before cryptography", async () => {
    const mutate = (update: (headers: Headers) => void) => {
      const request = vectorRequest()
      const headers = new Headers(request.headers)
      update(headers)
      return new Request(request, { headers })
    }
    const signatureInput = () => vector.request.headers["signature-input"]
    const cases: readonly [Request, string, VerifyPolicy?][] = [
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace(";created=1700000000", "")
          )
        ),
        "invalid_time"
      ],
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace(
              /keyid="[^"]+"/,
              'keyid="eip155:01:0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"'
            )
          )
        ),
        "invalid_keyid"
      ],
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace(
              "created=1700000000",
              "created=1700000000.0"
            )
          )
        ),
        "invalid_time"
      ],
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace(/nonce="[^"]+"/, "nonce=token")
          )
        ),
        "invalid_nonce"
      ],
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace(
              /nonce="[^"]+"/,
              `nonce="${"n".repeat(129)}"`
            )
          )
        ),
        "invalid_nonce"
      ],
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace("expires=1700000060", "expires=1700000400")
          )
        ),
        "request_validity_too_long",
        { maxValiditySec: 60 }
      ],
      [
        mutate((headers) =>
          headers.set(
            "signature-input",
            signatureInput().replace(' "@query"', "")
          )
        ),
        "insufficient_coverage"
      ],
      [
        mutate((headers) => headers.delete("content-digest")),
        "content_digest_required"
      ]
    ]

    for (const [request, reason, policy] of cases) {
      expect(
        await verifyDirect(request, new BoundedMemoryNonceStore(), policy)
      ).toMatchObject({
        ok: false,
        reason
      })
    }
  })

  test("accepts a principal's direct signature on delegation-enabled routes", async () => {
    expect(
      await verifyDirect(vectorRequest(), new BoundedMemoryNonceStore(), {
        disableDelegatedSignatures: false
      })
    ).toMatchObject({ delegated: false, ok: true })
  })

  test("distinguishes nonce_required from signature_invalidated", async () => {
    const account = privateKeyToAccount(
      "0x0000000000000000000000000000000000000000000000000000000000000001"
    )
    const replayable = await signRequest(
      "https://api.example/replayable",
      {
        address: account.address,
        chainId: 1,
        signMessage: (message) =>
          account.signMessage({ message: { raw: message } })
      },
      {
        created: 1_700_000_000,
        expires: 1_700_000_060,
        nonce: null
      }
    )

    expect(await verifyDirect(replayable.clone())).toEqual({
      ok: false,
      reason: "nonce_required"
    })
    expect(
      await verifyDirect(replayable.clone(), new BoundedMemoryNonceStore(), {
        nonce: "optional",
        replayableInvalidated: () => true
      })
    ).toMatchObject({ ok: true, replay: "replayable" })
    const longReplayable = await signRequest(
      "https://api.example/replayable",
      {
        address: account.address,
        chainId: 1,
        signMessage: (message) =>
          account.signMessage({ message: { raw: message } })
      },
      {
        created: 1_700_000_000,
        expires: 1_700_000_120,
        nonce: null
      }
    )
    expect(
      await verifyDirect(longReplayable, new BoundedMemoryNonceStore(), {
        nonce: "optional",
        replayableInvalidated: () => true
      })
    ).toEqual({ ok: false, reason: "signature_invalidated" })
  })

  test("a route that takes Replayable signatures only refuses a nonce and keeps no replay state", async () => {
    const account = privateKeyToAccount(
      "0x0000000000000000000000000000000000000000000000000000000000000001"
    )
    const signer = {
      address: account.address,
      chainId: 1,
      signMessage: (message: Uint8Array) =>
        account.signMessage({ message: { raw: message } })
    }
    const timing = { created: 1_700_000_000, expires: 1_700_000_060 }
    const withNonce = await signRequest(
      "https://api.example/feed",
      signer,
      timing
    )
    const nonceLess = await signRequest("https://api.example/feed", signer, {
      ...timing,
      nonce: null
    })
    const verify = (
      request: Request,
      policy: VerifyPolicy,
      nonceStore?: NonceStore
    ) =>
      verifyRequest({
        request: request.clone(),
        ...(nonceStore === undefined ? {} : { nonceStore }),
        policy: {
          clockSkewSec: 30,
          now: () => 1_700_000_001,
          disableDelegatedSignatures: true,
          ...policy
        },
        verifyMessage: universalNoCodeVerify
      })

    // The route consumes no nonce, so it refuses one: with or without a store.
    expect(await verify(withNonce, { nonce: "unsupported" })).toEqual({
      ok: false,
      reason: "nonce_not_supported"
    })
    const consumed: string[] = []
    const store: NonceStore = {
      consume: async (key) => {
        consumed.push(key)
        return true
      }
    }
    expect(await verify(withNonce, { nonce: "unsupported" }, store)).toEqual({
      ok: false,
      reason: "nonce_not_supported"
    })
    expect(consumed).toEqual([])
    expect(await verify(nonceLess, { nonce: "unsupported" })).toMatchObject({
      ok: true,
      replay: "replayable"
    })

    // A route that accepts a nonce needs a store to consume it in.
    expect(await verify(withNonce, {})).toMatchObject({
      ok: false,
      reason: "signature_verification_unavailable"
    })
    // A policy names one of the three postures.
    expect(
      await verify(nonceLess, { nonce: "sometimes" as never })
    ).toMatchObject({
      ok: false,
      reason: "signature_verification_unavailable"
    })
    // A route enforces any maximum, and the failure states it.
    expect(
      await verify(nonceLess, { nonce: "unsupported", maxValiditySec: 30 })
    ).toEqual({
      ok: false,
      reason: "request_validity_too_long",
      maxValiditySec: 30
    })
  })

  test("accepts Replayable signatures valid for at most 60 seconds by expiration alone", async () => {
    const account = privateKeyToAccount(
      "0x0000000000000000000000000000000000000000000000000000000000000001"
    )
    const signer = {
      address: account.address,
      chainId: 1,
      signMessage: (message: Uint8Array) =>
        account.signMessage({ message: { raw: message } })
    }
    let stateReads = 0
    const nonceStore = {
      consume: async () => {
        stateReads += 1
        return true
      }
    }
    const replayable = await signRequest(
      "https://api.example/replayable",
      signer,
      { created: 1_700_000_000, expires: 1_700_000_060, nonce: null }
    )
    for (let attempt = 0; attempt < 2; attempt += 1) {
      expect(
        await verifyDirect(replayable.clone(), nonceStore, {
          nonce: "optional"
        })
      ).toMatchObject({ ok: true, replay: "replayable" })
    }
    expect(stateReads).toBe(0)

    const longer = await signRequest("https://api.example/replayable", signer, {
      created: 1_700_000_000,
      expires: 1_700_000_061,
      nonce: null
    })
    expect(
      await verifyDirect(longer, nonceStore, { nonce: "optional" })
    ).toEqual({
      ok: false,
      reason: "request_validity_too_long",
      maxValiditySec: 60
    })
  })

  test("requires a fresh Request-Bound proof before changing early-invalidation state", async () => {
    const account = privateKeyToAccount(
      "0x0000000000000000000000000000000000000000000000000000000000000001"
    )
    const signer = {
      address: account.address,
      chainId: 1,
      signMessage: (message: Uint8Array) =>
        account.signMessage({ message: { raw: message } })
    }
    const nonceStore = new BoundedMemoryNonceStore()
    let invalidationUpdates = 0
    const invalidate = async (request: Request) => {
      const result = await verifyDirect(request, nonceStore, {
        disableDelegatedSignatures: true,
        nonce: "required",
        classBoundPolicies: []
      })
      if (result.ok) invalidationUpdates += 1
      return result
    }
    const options = { created: 1_700_000_000, expires: 1_700_000_060 }
    const replayable = await signRequest(
      "https://api.example/invalidate",
      signer,
      {
        ...options,
        nonce: null
      }
    )
    expect(await invalidate(replayable)).toEqual({
      ok: false,
      reason: "nonce_required"
    })
    expect(invalidationUpdates).toBe(0)
    const classBound = await signRequest(
      "https://api.example/invalidate",
      signer,
      {
        ...options,
        binding: "class-bound",
        components: ["@authority"]
      }
    )
    expect(await invalidate(classBound)).toEqual({
      ok: false,
      reason: "insufficient_coverage"
    })
    expect(invalidationUpdates).toBe(0)
    const requestBound = await signRequest(
      "https://api.example/invalidate",
      signer,
      options
    )
    expect((await invalidate(requestBound.clone())).ok).toBe(true)
    expect(await invalidate(requestBound)).toEqual({
      ok: false,
      reason: "nonce_reused"
    })
    expect(invalidationUpdates).toBe(1)
  })

  test("does not consume the nonce when a changed query has a bad signature", async () => {
    const store = new BoundedMemoryNonceStore()
    expect(
      await verifyDirect(
        vectorRequest("https://api.example/items?view=changed"),
        store
      )
    ).toEqual({ ok: false, reason: "bad_signature" })
    expect((await verifyDirect(vectorRequest(), store)).ok).toBe(true)
  })
})

describe("MCP profile conformance vectors", () => {
  const mcpVectors = fixture.vectors.filter(({ id }) => id.startsWith("mcp-"))
  const requestFor = (entry: (typeof fixture.vectors)[number]) =>
    new Request(entry.request.url, {
      body: entry.request.body,
      headers: fixtureHeaders(entry.request.headers),
      method: entry.request.method
    })
  const profile = (entry: (typeof fixture.vectors)[number]): VerifyPolicy => ({
    contentDigest: "required",
    now: () =>
      entry.id === "mcp-server-discover" ? 1_700_000_101 : 1_700_000_201,
    nonce: "required",
    requiredCoveredHeadersWhenPresent: [
      "mcp-protocol-version",
      "mcp-method",
      "mcp-name"
    ]
  })

  test("verifies signed discovery and tool-call requests", async () => {
    expect(mcpVectors).toHaveLength(2)
    for (const entry of mcpVectors) {
      expect(
        await verifyDirect(
          requestFor(entry),
          new BoundedMemoryNonceStore(),
          profile(entry)
        )
      ).toMatchObject({ ok: true, binding: "request-bound" })
    }
  })

  test("rejects signed MCP header tampering and replay", async () => {
    const entry = mcpVectors.find(({ id }) => id === "mcp-tools-call")
    if (entry === undefined) throw new Error("MCP tool-call vector is missing.")
    const request = requestFor(entry)
    const headers = new Headers(request.headers)
    headers.set("mcp-name", "slice_get_store")
    expect(
      await verifyDirect(
        new Request(request, { headers }),
        new BoundedMemoryNonceStore(),
        profile(entry)
      )
    ).toMatchObject({ ok: false, reason: "bad_signature" })

    const store = new BoundedMemoryNonceStore()
    expect(
      (await verifyDirect(request.clone(), store, profile(entry))).ok
    ).toBe(true)
    expect(await verifyDirect(request.clone(), store, profile(entry))).toEqual({
      ok: false,
      reason: "nonce_reused"
    })
  })
})

import { describe, expect, test } from "bun:test"
import { recoverAddress } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { signRequest } from "../../sign"
import type {
  Delegation,
  DelegationChain,
  DelegationGrantCache,
  DelegationLink,
  VerifyFailReason
} from "../../types"
import { verifyRequest } from "../../verify"
import { Erc8128Error } from "../Erc8128Error"
import { formatErc8128ProblemDetails } from "../problemDetails"
import { createUniversalAccountVerifier } from "../universalAccountVerification"
import { bytesToHex } from "../utilities"
import { encodeDelegationLinkCbor } from "./cbor"
import { completeDelegationGrant } from "./createDelegationGrant"
import { createDelegatedSignerClient } from "./delegatedSignerClient"
import { getDelegateId } from "./delegateProfile"
import {
  formatDelegationField,
  getDelegationProofMessage,
  getDelegationTypedData,
  hashDelegation,
  parseDelegationField
} from "./delegationField"

// Ethereum delegates are verified as Accounts; these have no code.
const noCodeAccounts = createUniversalAccountVerifier({
  getCode: async () => "0x" as const,
  verifySmartAccount: async () => false
})

const root = privateKeyToAccount(`0x${"31".repeat(32)}`)
const delegate = privateKeyToAccount(`0x${"32".repeat(32)}`)
const leaf = privateKeyToAccount(`0x${"33".repeat(32)}`)
const now = 1_700_000_000
const rootId = `eip155:1:${root.address.toLowerCase()}`
const delegateId = `eip155:1:${delegate.address.toLowerCase()}`
const leafId = `eip155:1:${leaf.address.toLowerCase()}`

const baseGrant: Delegation = {
  issuer: rootId,
  delegate: delegateId,
  audienceScopes: [
    {
      audience: "https://api.example",
      scopes: ["resource:read", "resource:write"]
    },
    { audience: "https://backup.example", scopes: ["resource:read"] }
  ],
  id: `0x${"41".repeat(32)}`,
  epoch: 7,
  validAfter: now - 100,
  validUntil: now + 600,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128",
  remainingDelegations: 2,
  requiredComponents: [],
  parentGrantHash: `0x${"00".repeat(32)}`
}

const signer = (account: typeof delegate) => ({
  address: account.address,
  chainId: 1,
  signMessage: (message: Uint8Array) =>
    account.signMessage({ message: { raw: bytesToHex(message) } })
})

const makeLink = async (
  grant: Delegation,
  account: typeof root | typeof delegate = root
): Promise<DelegationLink> => {
  const prepared = {
    digest: hashDelegation(grant),
    grant,
    typedData: getDelegationTypedData(grant)
  }
  return completeDelegationGrant(
    prepared,
    await account.signTypedData(prepared.typedData)
  )
}

const makeRequest = async ({
  account = delegate,
  chain,
  created = now,
  expires = now + 60,
  label,
  nonce = "negative-vector-nonce",
  url = "https://api.example/resource"
}: {
  account?: typeof delegate
  chain?: DelegationChain
  created?: number
  expires?: number
  label?: string
  nonce?: string | null
  url?: string
} = {}) => {
  const resolvedChain = chain ?? { links: [await makeLink(baseGrant)] }
  return createDelegatedSignerClient(
    signer(account),
    resolvedChain
  ).signRequest(url, {
    created,
    expires,
    ...(label === undefined ? {} : { label }),
    nonce
  })
}

const replaceHeader = (
  request: Request,
  name: string,
  value: string | null
) => {
  const headers = new Headers(request.headers)
  if (value === null) headers.delete(name)
  else headers.set(name, value)
  return new Request(request, { headers })
}

type VerifyOptions = {
  accountBudget?: number
  cache?: DelegationGrantCache
  cacheTtl?: number
  delegation?: boolean
  digest?: "unavailable" | "valid" | "invalid"
  maxChainDepth?: number
  maxGrantValiditySec?: number
  now?: number
  scopesSupported?: boolean
  status?: "valid" | "revoked" | "epoch-mismatch" | "unavailable"
}

const evaluate = async (request: Request, options: VerifyOptions = {}) => {
  let nonceConsumes = 0
  let digestCalls = 0
  const result = await verifyRequest({
    request,
    nonceStore: {
      consume: async () => {
        nonceConsumes += 1
        return true
      }
    },
    policy: {
      now: () => options.now ?? now,
      clockSkewSec: 0,
      maxAccountVerificationCalls: options.accountBudget,
      authority: { scopes: ["resource:read"] },
      ...(options.delegation === false
        ? {}
        : {
            delegation: {
              grantCache: options.cache,
              grantCacheTtlSec: options.cacheTtl,
              maxChainDepth: options.maxChainDepth,
              maxGrantValiditySec: options.maxGrantValiditySec,
              scopesSupported: options.scopesSupported,
              verifyStatuses: (contexts) =>
                contexts.map(() => options.status ?? "valid")
            }
          })
    },
    verifyDigest:
      options.digest === "unavailable"
        ? undefined
        : async ({ address, digest, signature }) => {
            digestCalls += 1
            if (options.digest === "invalid") return false
            return (
              (
                await recoverAddress({ hash: digest, signature })
              ).toLowerCase() === address.toLowerCase()
            )
          },
    verifyMessage: noCodeAccounts
  })
  return { digestCalls, nonceConsumes, result }
}

const expectFailure = async (
  request: Request,
  reason: VerifyFailReason,
  status: 400 | 401 | 403 | 503,
  options: VerifyOptions = {}
) => {
  const outcome = await evaluate(request, options)
  expect(outcome.result).toMatchObject({ ok: false, reason })
  if (outcome.result.ok) throw new Error("Expected verification failure.")
  expect(formatErc8128ProblemDetails(outcome.result).status).toBe(status)
  expect(outcome.nonceConsumes).toBe(0)
  return outcome
}

describe("delegated negative and classification vectors", () => {
  test("classifies malformed and uncovered delegation fields, whatever their size", async () => {
    const request = await makeRequest()
    for (const malformed of [
      replaceHeader(request, "erc-8128-delegation", null),
      replaceHeader(request, "erc-8128-delegation", "g1=:AA==:"),
      replaceHeader(
        request,
        "erc-8128-delegation",
        (request.headers.get("erc-8128-delegation") ?? "").replace(
          "g0=",
          "g01="
        )
      ),
      replaceHeader(request, "erc-8128-delegation", "g0=token")
    ]) {
      await expectFailure(malformed, "bad_delegation_field", 401)
    }
    // Past the former 16 KiB field default: refused as malformed, not for
    // its size.
    await expectFailure(
      replaceHeader(
        request,
        "erc-8128-delegation",
        `g0=:${"A".repeat(16_400)}:`
      ),
      "bad_delegation_field",
      401
    )
    await expectFailure(
      replaceHeader(
        request,
        "signature-input",
        (request.headers.get("signature-input") ?? "").replace(
          ' "erc-8128-delegation";sf',
          ""
        )
      ),
      "delegation_not_covered",
      401
    )
  })

  test("classifies delegate and recursive continuity failures", async () => {
    const request = await makeRequest()
    await expectFailure(
      replaceHeader(
        request,
        "signature-input",
        (request.headers.get("signature-input") ?? "").replace(
          `keyid="${delegateId}"`,
          `keyid="${rootId}"`
        )
      ),
      "delegate_mismatch",
      401
    )

    const badRoot = await makeLink({
      ...baseGrant,
      parentGrantHash: `0x${"99".repeat(32)}`
    })
    await expectFailure(
      replaceHeader(
        request,
        "erc-8128-delegation",
        formatDelegationField({ links: [badRoot] })
      ),
      "bad_delegation_field",
      401
    )

    const parent = await makeLink(baseGrant)
    const validChild = await makeLink(
      {
        ...baseGrant,
        issuer: delegateId,
        remainingDelegations: 1,
        delegate: leafId,
        audienceScopes: [
          { audience: "https://api.example", scopes: ["resource:read"] }
        ],
        id: `0x${"42".repeat(32)}`,
        validAfter: now - 50,
        validUntil: now + 300,
        parentGrantHash: hashDelegation(baseGrant)
      },
      delegate
    )
    const depthTwo = await makeRequest({
      account: leaf,
      chain: { links: [parent, validChild] }
    })
    const invalidChild = await makeLink(
      { ...validChild.grant, parentGrantHash: `0x${"98".repeat(32)}` },
      delegate
    )
    await expectFailure(
      replaceHeader(
        depthTwo,
        "erc-8128-delegation",
        formatDelegationField({ links: [parent, invalidChild] })
      ),
      "delegation_chain_discontinuous",
      401
    )
  })

  test("rejects audience, scopes, window, and validity attenuation", async () => {
    const parent = await makeLink(baseGrant)
    const childBase: Delegation = {
      ...baseGrant,
      issuer: delegateId,
      remainingDelegations: 1,
      delegate: leafId,
      audienceScopes: [
        { audience: "https://api.example", scopes: ["resource:read"] }
      ],
      id: `0x${"43".repeat(32)}`,
      validAfter: now - 50,
      validUntil: now + 300,
      parentGrantHash: hashDelegation(baseGrant)
    }
    const validChild = await makeLink(childBase, delegate)
    const request = await makeRequest({
      account: leaf,
      chain: { links: [parent, validChild] }
    })
    const broadenings: Delegation[] = [
      {
        ...childBase,
        audienceScopes: [{ audience: "https://outside.example", scopes: [] }]
      },
      {
        ...childBase,
        audienceScopes: [
          {
            audience: "https://api.example",
            scopes: ["outside:scope"]
          }
        ]
      },
      // The parent holds resource:write only at api.example.
      {
        ...childBase,
        audienceScopes: [
          {
            audience: "https://backup.example",
            scopes: ["resource:write"]
          }
        ]
      },
      { ...childBase, validAfter: baseGrant.validAfter - 1 },
      { ...childBase, validUntil: baseGrant.validUntil + 1 },
      {
        ...childBase,
        maxRequestValiditySeconds: baseGrant.maxRequestValiditySeconds + 1
      }
    ]
    for (const broadened of broadenings) {
      await expectFailure(
        replaceHeader(
          request,
          "erc-8128-delegation",
          formatDelegationField({
            links: [parent, await makeLink(broadened, delegate)]
          })
        ),
        "delegation_attenuation_violation",
        401
      )
    }
  })

  test("classifies grant and request window failures", async () => {
    const request = await makeRequest()
    const cases: readonly [
      Partial<Delegation>,
      VerifyFailReason,
      VerifyOptions
    ][] = [
      [
        { validAfter: now + 1, validUntil: now + 601 },
        "grant_not_yet_valid",
        {}
      ],
      [{ validAfter: now - 700, validUntil: now - 1 }, "grant_expired", {}],
      [{}, "grant_validity_too_long", { maxGrantValiditySec: 100 }],
      [
        { maxRequestValiditySeconds: 30 },
        "delegation_request_validity_exceeded",
        {}
      ]
    ]
    for (const [changes, reason, options] of cases) {
      const changed = await makeLink({ ...baseGrant, ...changes })
      await expectFailure(
        replaceHeader(
          request,
          "erc-8128-delegation",
          formatDelegationField({ links: [changed] })
        ),
        reason,
        401,
        options
      )
    }

    const earlyRequest = await makeRequest({
      created: now - 1,
      expires: now + 59,
      nonce: "outside-grant-window"
    })
    await expectFailure(
      replaceHeader(
        earlyRequest,
        "erc-8128-delegation",
        formatDelegationField({
          links: [await makeLink({ ...baseGrant, validAfter: now })]
        })
      ),
      "request_outside_grant_window",
      401
    )
  })

  test("classifies component, replay, scopes, and status failures", async () => {
    const request = await makeRequest()
    for (const [components, reason] of [
      [["@status"], "delegation_components_unsupported"],
      [["x-required"], "delegation_components_uncovered"]
    ] as const) {
      await expectFailure(
        replaceHeader(
          request,
          "erc-8128-delegation",
          formatDelegationField({
            links: [
              await makeLink({
                ...baseGrant,
                requiredComponents: [...components]
              })
            ]
          })
        ),
        reason,
        401
      )
    }

    await expectFailure(
      new Request("https://outside.example/resource", {
        headers: request.headers,
        method: request.method
      }),
      "audience_mismatch",
      401
    )
    await expectFailure(request, "unsupported_delegation", 401, {
      delegation: false
    })
    await expectFailure(request, "unsupported_scopes", 401, {
      scopesSupported: false
    })
    await expectFailure(request, "authorization_epoch_mismatch", 401, {
      status: "epoch-mismatch"
    })
    await expectFailure(request, "revocation_unavailable", 503, {
      status: "unavailable"
    })
    await expectFailure(request, "grant_verification_unavailable", 503, {
      digest: "unavailable"
    })
  })

  test("expires positive grant-cache entries and budgets delegated candidates", async () => {
    let currentTime = now
    let cacheExpiry = 0
    const cache: DelegationGrantCache = {
      get: () => (cacheExpiry > currentTime ? true : undefined),
      set: (_key, expiresAt) => {
        cacheExpiry = expiresAt
      }
    }
    const first = await makeRequest({ nonce: "cache-first-nonce" })
    expect((await evaluate(first, { cache, now: currentTime })).result.ok).toBe(
      true
    )
    currentTime += 61
    const second = await makeRequest({
      created: currentTime,
      expires: currentTime + 60,
      nonce: "cache-second-nonce"
    })
    expect(
      (await evaluate(second, { cache, now: currentTime })).digestCalls
    ).toBe(1)

    const invalidOne = await makeRequest({
      label: "first",
      nonce: "budget-first-nonce"
    })
    const invalidTwo = await makeRequest({
      label: "second",
      nonce: "budget-second-nonce"
    })
    const headers = new Headers(invalidOne.headers)
    headers.set(
      "signature-input",
      `${invalidOne.headers.get("signature-input")}, ${invalidTwo.headers.get("signature-input")}`
    )
    headers.set(
      "signature",
      `${invalidOne.headers.get("signature")}, ${invalidTwo.headers.get("signature")}`
    )
    const budgeted = await expectFailure(
      new Request(invalidOne, { headers }),
      "bad_grant_signature",
      401,
      { accountBudget: 2, digest: "invalid" }
    )
    expect(budgeted.digestCalls).toBe(2)
  })

  test("bypasses proof-cache reads and writes when its TTL is zero", async () => {
    let reads = 0
    let writes = 0
    const cache: DelegationGrantCache = {
      get: () => {
        reads += 1
        return true
      },
      set: () => {
        writes += 1
      }
    }
    const request = await makeRequest({ nonce: "zero-cache-ttl-01" })
    const evaluated = await evaluate(request, { cache, cacheTtl: 0 })

    expect(evaluated.result.ok).toBe(true)
    expect(evaluated.digestCalls).toBe(1)
    expect(reads).toBe(0)
    expect(writes).toBe(0)
  })

  test("reuses a root proof result for at most 60 seconds after the root's code changes", async () => {
    // ERC-8395 Account-code change vector: between requests the root's code
    // changes, so `verifyDigest` stops accepting its proof.
    let currentTime = now
    const entries = new Map<string, number>()
    const cache: DelegationGrantCache = {
      get: (key) => ((entries.get(key) ?? 0) > currentTime ? true : undefined),
      set: (key, expiresAt) => {
        entries.set(key, expiresAt)
      }
    }
    const requestAt = (time: number, nonce: string) =>
      makeRequest({ created: time, expires: time + 60, nonce })

    const stored = await evaluate(await requestAt(now, "code-change-store"), {
      cache
    })
    expect(stored.result.ok).toBe(true)
    expect([...entries.values()]).toEqual([now + 60])

    await expectFailure(
      await requestAt(now, "code-change-fresh"),
      "bad_grant_signature",
      401,
      { digest: "invalid" }
    )
    currentTime = now + 30
    const cached = await evaluate(
      await requestAt(currentTime, "code-change-cached"),
      { cache, digest: "invalid", now: currentTime }
    )
    expect(cached.result.ok).toBe(true)
    expect(cached.digestCalls).toBe(0)
    currentTime = now + 61
    await expectFailure(
      await requestAt(currentTime, "code-change-expired"),
      "bad_grant_signature",
      401,
      { cache, digest: "invalid", now: currentTime }
    )
  })

  test("keeps a local child proof until its grant ends and a root result for the TTL", async () => {
    const expiries = new Map<string, number>()
    const cache: DelegationGrantCache = {
      get: () => undefined,
      set: (key, expiresAt) => {
        expiries.set(key, expiresAt)
      }
    }
    // A P-256 delegate's proof of its child is local.
    const revocationAccount = { address: root.address, chainId: 1 }
    const key = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )
    const { x, y } = await crypto.subtle.exportKey("jwk", key.publicKey)
    const parentGrant: Delegation = {
      ...baseGrant,
      delegate: JSON.stringify({ crv: "P-256", kty: "EC", x, y }),
      delegateProfile: "ecdsa-p256-sha256"
    }
    const parent = await makeLink(parentGrant)
    const childGrant: Delegation = {
      ...baseGrant,
      issuer: getDelegateId(parentGrant),
      remainingDelegations: 1,
      delegate: leafId,
      audienceScopes: [
        { audience: "https://api.example", scopes: ["resource:read"] }
      ],
      id: `0x${"44".repeat(32)}`,
      validAfter: now - 50,
      validUntil: now + 300,
      parentGrantHash: hashDelegation(parentGrant)
    }
    const child: DelegationLink = {
      grant: childGrant,
      signature: bytesToHex(
        new Uint8Array(
          await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            key.privateKey,
            Uint8Array.from(
              getDelegationProofMessage(childGrant, revocationAccount)
            )
          )
        )
      )
    }
    const request = await makeRequest({
      account: leaf,
      chain: { links: [parent, child] },
      nonce: "local-proof-lifetime"
    })

    expect((await evaluate(request, { cache })).result.ok).toBe(true)
    expect(expiries).toEqual(
      new Map([
        [
          `${hashDelegation(child.grant, revocationAccount)}\u0000${child.signature}`,
          now + 300
        ],
        [`${hashDelegation(parentGrant)}\u0000${parent.signature}`, now + 60]
      ])
    )
  })

  test("shares the eight-candidate limit across direct and delegated tags", async () => {
    const delegated = await makeRequest({ label: "delegated" })
    const direct = await Promise.all(
      Array.from({ length: 8 }, (_, index) =>
        signRequest("https://api.example/resource", signer(root), {
          created: now,
          expires: now + 60,
          label: `direct${index}`,
          nonce: `mixed-candidate-${index}`
        })
      )
    )
    const headers = new Headers(delegated.headers)
    headers.set(
      "signature-input",
      [delegated, ...direct]
        .map((request) => request.headers.get("signature-input"))
        .join(", ")
    )
    headers.set(
      "signature",
      [delegated, ...direct]
        .map((request) => request.headers.get("signature"))
        .join(", ")
    )
    await expectFailure(
      new Request(delegated, { headers }),
      "signature_too_large",
      400
    )
  })

  test("keys the positive proof cache by the grant digest and signature bytes", async () => {
    const entries = new Map<string, number>()
    const reads: string[] = []
    const cache: DelegationGrantCache = {
      get: (key) => {
        reads.push(key)
        return (entries.get(key) ?? 0) > now ? true : undefined
      },
      set: (key, expiresAt) => {
        entries.set(key, expiresAt)
      }
    }
    const link = await makeLink(baseGrant)
    const digest = hashDelegation(baseGrant)
    const verifyWith = async (
      signature: DelegationLink["signature"],
      nonce: string
    ) =>
      evaluate(
        await makeRequest({
          chain: { links: [{ ...link, signature }] },
          nonce
        }),
        { cache }
      )
    expect(
      (await verifyWith(link.signature, "proof-cache-store")).result.ok
    ).toBe(true)
    expect([...entries.keys()]).toEqual([`${digest}\u0000${link.signature}`])
    const hit = await verifyWith(link.signature, "proof-cache-hit")
    expect(hit.result.ok).toBe(true)
    expect(hit.digestCalls).toBe(0)

    // The same grant digest with other signature bytes must miss the entry.
    const forged: DelegationLink["signature"] = `0x${link.signature.slice(2, -2)}${link.signature.endsWith("1b") ? "1c" : "1b"}`
    const miss = await verifyWith(forged, "proof-cache-miss")
    expect(miss.result).toEqual({ ok: false, reason: "bad_grant_signature" })
    expect(miss.digestCalls).toBe(1)
    expect(reads.at(-1)).toBe(`${digest}\u0000${forged}`)
    expect(entries.size).toBe(1)
  })

  test("counts links against the configured depth before decoding any", async () => {
    const request = await makeRequest()
    // Undecodable members: a count failure cannot come from decoding them.
    const members = (count: number) =>
      Array.from({ length: count }, (_, index) => `g${index}=:AAAA:`).join(", ")
    const withField = (count: number) =>
      replaceHeader(request, "erc-8128-delegation", members(count))
    await expectFailure(withField(4), "bad_delegation_field", 401)
    await expectFailure(withField(5), "delegation_chain_too_long", 400)
    await expectFailure(withField(33), "delegation_chain_too_long", 400, {
      maxChainDepth: 32
    })
    // Beyond the Structured Field member bound, the field is still too long.
    await expectFailure(withField(65), "delegation_chain_too_long", 400, {
      maxChainDepth: 32
    })
    expect(
      (
        await evaluate(await makeRequest({ nonce: "depth-32-policy" }), {
          maxChainDepth: 32
        })
      ).result.ok
    ).toBe(true)
    // A depth the implementation cannot honor invalidates the policy.
    await expectFailure(request, "signature_verification_unavailable", 503, {
      maxChainDepth: 33
    })

    const code = (operation: () => unknown) => {
      try {
        operation()
      } catch (error) {
        return error instanceof Erc8128Error ? error.code : "other"
      }
      return undefined
    }
    expect(code(() => parseDelegationField(members(33)))).toBe(
      "DELEGATION_CHAIN_TOO_LONG"
    )
    expect(code(() => parseDelegationField(members(3), {}, 2))).toBe(
      "DELEGATION_CHAIN_TOO_LONG"
    )
    const link = await makeLink(baseGrant)
    expect(
      code(() =>
        formatDelegationField({
          links: Array.from({ length: 33 }, () => link)
        })
      )
    ).toBe("DELEGATION_CHAIN_TOO_LONG")
  })

  test("rejects non-canonical Audiences on the wire before cryptography", async () => {
    const request = await makeRequest()
    for (const audience of [
      "https://api.example:443",
      "https://bücher.example",
      "https://api.example.",
      "https://user@api.example",
      "https://api.example?query",
      "https://api.example#fragment",
      "https://*.example",
      "https://api.example/",
      "https://API.example",
      "http://api.example",
      "http://localhost:3000"
    ]) {
      // Encoded without grant validation, as an attacker could send it.
      const bytes = encodeDelegationLinkCbor({
        grant: {
          ...baseGrant,
          audienceScopes: [{ audience, scopes: ["resource:read"] }]
        },
        signature: `0x${"01".repeat(65)}`
      })
      const outcome = await expectFailure(
        replaceHeader(
          request,
          "erc-8128-delegation",
          `g0=:${Buffer.from(bytes).toString("base64")}:`
        ),
        "bad_delegation_field",
        401
      )
      expect(outcome.digestCalls).toBe(0)
    }
  })

  test("applies RFC 9651 last-wins to a repeated g0 member", async () => {
    const request = await makeRequest({ nonce: "repeated-g0-member" })
    const field = request.headers.get("erc-8128-delegation") ?? ""
    // The covered ;sf value serializes only the surviving last g0.
    expect(
      (
        await evaluate(
          replaceHeader(request, "erc-8128-delegation", `g0=:AAAA:, ${field}`)
        )
      ).result
    ).toMatchObject({ ok: true, delegated: true })
    await expectFailure(
      replaceHeader(request, "erc-8128-delegation", `${field}, g0=:AAAA:`),
      "bad_delegation_field",
      401
    )
  })
})

import { describe, expect, test } from "bun:test"
import { concatHex, keccak256 } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { buildAcceptSignatureHeader } from "./lib/acceptSignature"
import { formatErc8128Challenge } from "./lib/challenge"
import { createDelegatedSignerClient } from "./lib/delegation/delegatedSignerClient"
import {
  getDelegateId,
  SUPPORTED_REGISTERED_DELEGATE_PROFILES
} from "./lib/delegation/delegateProfile"
import {
  encodeDelegationLink,
  getDelegationProofMessage,
  getDelegationTypedData,
  hashDelegation
} from "./lib/delegation/delegationField"
import { createMlDsaDelegateSigner } from "./lib/delegation/mlDsa"
import { verifyCanonicalEoaDigestSignature } from "./lib/ecdsa"
import { createSignatureBaseMinimal } from "./lib/engine/createSignatureBase"
import { parseSignatureInputHeader } from "./lib/engine/createSignatureInput"
import { formatErc8128ProblemDetails } from "./lib/problemDetails"
import { createUniversalAccountVerifier } from "./lib/universalAccountVerification"
import { base64Encode, bytesToHex } from "./lib/utilities"
import { BoundedMemoryNonceStore } from "./stores"
import type {
  Delegation,
  DelegationFieldResolution,
  DelegationLink,
  DelegationStatusContext,
  RegisteredDelegateSigner,
  SetHeadersFn,
  VerifyFailReason,
  VerifyPolicy
} from "./types"
import { verifyRequest } from "./verify"

// Ethereum delegates are verified as Accounts; these have no code.
const noCodeAccounts = createUniversalAccountVerifier({
  getCode: async () => "0x" as const,
  verifySmartAccount: async () => false
})

const root = privateKeyToAccount(`0x${"01".padStart(64, "0")}`)
const ethereumDelegate = privateKeyToAccount(`0x${"02".padStart(64, "0")}`)
const revocationAccount = { address: root.address, chainId: 1 }
const rootId = `eip155:1:${root.address.toLowerCase()}`
const now = 1_700_000_000

async function p256Signer(): Promise<RegisteredDelegateSigner> {
  const key = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  )
  const jwk = await crypto.subtle.exportKey("jwk", key.publicKey)
  if (jwk.x === undefined || jwk.y === undefined)
    throw new Error("Missing public key coordinates.")
  return {
    delegateProfile: "ecdsa-p256-sha256",
    delegate: JSON.stringify({ crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y }),
    sign: async (message) =>
      new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          key.privateKey,
          new Uint8Array(message)
        )
      )
  }
}

async function rootGrant(
  signer: RegisteredDelegateSigner,
  overrides: Partial<Delegation> = {}
): Promise<DelegationLink> {
  const grant: Delegation = {
    issuer: rootId,
    delegate: signer.delegate,
    delegateProfile: signer.delegateProfile,
    audienceScopes: [
      { audience: "https://api.example", scopes: ["resource:read"] }
    ],
    id: `0x${"11".repeat(32)}`,
    epoch: 3,
    validAfter: now - 30,
    validUntil: now + 300,
    maxRequestValiditySeconds: 60,
    remainingDelegations: 2,
    requiredComponents: [],
    parentGrantHash: `0x${"00".repeat(32)}`,
    ...overrides
  }
  return {
    grant,
    signature: await root.signTypedData(getDelegationTypedData(grant))
  }
}

function verify(
  request: Request,
  options: {
    policy?: VerifyPolicy
    nonceStore?: BoundedMemoryNonceStore
    onStatuses?: (contexts: readonly DelegationStatusContext[]) => void
    onDigest?: () => void
    setHeaders?: SetHeadersFn
  } = {}
) {
  return verifyRequest({
    request,
    nonceStore: options.nonceStore ?? new BoundedMemoryNonceStore(),
    ...(options.setHeaders === undefined
      ? {}
      : { setHeaders: options.setHeaders }),
    // Only the Ethereum delegate is an Account; a registered key never is.
    verifyMessage: (args) => {
      if (args.address.toLowerCase() !== ethereumDelegate.address.toLowerCase())
        throw new Error("Registered keys never use Account callbacks.")
      return noCodeAccounts(args)
    },
    verifyDigest: (args) => {
      options.onDigest?.()
      return verifyCanonicalEoaDigestSignature(args)
    },
    policy: {
      now: () => now,
      clockSkewSec: 0,
      supportedChains: [10],
      delegation: {
        verifyStatuses: (contexts) => {
          options.onStatuses?.(contexts)
          return contexts.map(() => "valid")
        }
      },
      ...options.policy
    }
  })
}

const signingOptions = { created: now, expires: now + 60 }

describe("registered delegated authentication", () => {
  test("verifies P-256 requests without Account code classification or leaf chain restrictions", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", signingOptions)
    let accountProofs = 0
    expect(
      await verify(request, {
        onDigest: () => {
          accountProofs += 1
        }
      })
    ).toMatchObject({
      ok: true,
      delegated: true,
      principal: { address: root.address.toLowerCase(), chainId: 1 },
      signer: { keyid: getDelegateId(link.grant) },
      replay: "non-replayable",
      binding: "request-bound"
    })
    expect(accountProofs).toBe(1)
  })

  test("verifies a JWK child proof over EIP-712 B and derives its revocation handle", async () => {
    const signer = await p256Signer()
    const parent = await rootGrant(signer)
    const child: Delegation = {
      ...parent.grant,
      issuer: getDelegateId(parent.grant),
      delegate: `eip155:1:${ethereumDelegate.address.toLowerCase()}`,
      delegateProfile: "erc8128",
      id: `0x${"22".repeat(32)}`,
      remainingDelegations: 1,
      parentGrantHash: hashDelegation(parent.grant)
    }
    const proofMessage = getDelegationProofMessage(child, revocationAccount)
    expect(proofMessage.length).toBe(66)
    expect(bytesToHex(proofMessage.slice(0, 2))).toBe("0x1901")
    const childLink = {
      grant: child,
      signature: bytesToHex(await signer.sign(proofMessage))
    }
    const client = createDelegatedSignerClient(
      {
        address: ethereumDelegate.address,
        chainId: 1,
        signMessage: (message) =>
          ethereumDelegate.signMessage({ message: { raw: message } })
      },
      { links: [parent, childLink] }
    )
    const request = await client.signRequest(
      "https://api.example/resource",
      signingOptions
    )
    let accountProofs = 0
    let checked: readonly DelegationStatusContext[] = []
    expect(
      await verify(request, {
        policy: { supportedChains: [1] },
        onDigest: () => {
          accountProofs += 1
        },
        onStatuses: (contexts) => {
          checked = contexts
        }
      })
    ).toMatchObject({
      ok: true,
      delegated: true,
      signer: { address: ethereumDelegate.address.toLowerCase() }
    })
    expect(accountProofs).toBe(1)
    expect(
      checked.map(({ revocationAccount: account }) =>
        account.address.toLowerCase()
      )
    ).toEqual([root.address.toLowerCase(), root.address.toLowerCase()])
    expect(
      checked.map(({ revocationAccount: account }) => account.chainId)
    ).toEqual([1, 1])
    expect(checked[0]?.registryHandle).toBe(parent.grant.id)
    expect(checked[1]?.registryHandle).toBe(
      keccak256(concatHex([child.parentGrantHash, child.id]))
    )
  })

  test("rejects a registered child proof that signs D instead of B", async () => {
    const signer = await p256Signer()
    const parent = await rootGrant(signer)
    const child: Delegation = {
      ...parent.grant,
      issuer: getDelegateId(parent.grant),
      id: `0x${"33".repeat(32)}`,
      remainingDelegations: 1,
      parentGrantHash: hashDelegation(parent.grant)
    }
    const digest = hashDelegation(child, revocationAccount)
    const signature = bytesToHex(
      await signer.sign(
        Uint8Array.from(digest.slice(2).match(/../g) ?? [], (byte) =>
          Number.parseInt(byte, 16)
        )
      )
    )
    const request = await createDelegatedSignerClient(signer, {
      links: [parent, { grant: child, signature }]
    }).signRequest("https://api.example/resource", signingOptions)
    expect(await verify(request)).toEqual({
      ok: false,
      reason: "bad_grant_signature"
    })
  })

  test("rejects invalid key IDs and mismatched algorithms before proof callbacks", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    const signed = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", signingOptions)
    let proofs = 0
    const invalidCases: [string, VerifyFailReason][] = [
      ['keyid="not-a-thumbprint"', "invalid_keyid"],
      [
        `keyid="urn:ietf:params:oauth:jwk-thumbprint:sha-256:${"A".repeat(43)}"`,
        "delegate_mismatch"
      ]
    ]
    for (const [replacement, reason] of invalidCases) {
      const headers = new Headers(signed.headers)
      headers.set(
        "signature-input",
        (headers.get("signature-input") ?? "").replace(
          /keyid="[^"]*"/,
          replacement
        )
      )
      expect(
        await verify(new Request(signed, { headers }), {
          onDigest: () => {
            proofs += 1
          }
        })
      ).toEqual({ ok: false, reason })
    }
    const headers = new Headers(signed.headers)
    headers.set(
      "signature-input",
      `${headers.get("signature-input")};alg="ed25519"`
    )
    expect(
      await verify(new Request(signed, { headers }), {
        onDigest: () => {
          proofs += 1
        }
      })
    ).toEqual({ ok: false, reason: "unsupported_algorithm" })
    expect(proofs).toBe(0)
  })

  test("accepts an explicit String alg matching the grant and rejects a Token alg", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", signingOptions)
    const headers = new Headers(request.headers)
    headers.set(
      "signature-input",
      `${headers.get("signature-input")};alg="ecdsa-p256-sha256"`
    )
    const candidate = parseSignatureInputHeader(
      headers.get("signature-input") ?? ""
    )[0]
    if (candidate === undefined)
      throw new Error("Missing registered signature candidate.")
    const signatureBase = createSignatureBaseMinimal({
      request,
      components: candidate.components,
      signatureParamsValue: candidate.signatureParamsValue
    })
    headers.set(
      "signature",
      `${candidate.label}=:${base64Encode(await signer.sign(signatureBase))}:`
    )
    expect((await verify(new Request(request, { headers }))).ok).toBe(true)
    headers.set(
      "signature-input",
      (headers.get("signature-input") ?? "").replace(
        'alg="ecdsa-p256-sha256"',
        "alg=ecdsa-p256-sha256"
      )
    )
    expect(await verify(new Request(request, { headers }))).toEqual({
      ok: false,
      reason: "unsupported_algorithm"
    })
  })

  test("verifies an ML-DSA-44 request, which names no alg, under an Ethereum root", async () => {
    const signer = await createMlDsaDelegateSigner({
      seed: crypto.getRandomValues(new Uint8Array(32))
    })
    const link = await rootGrant(signer)
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", signingOptions)
    const input = request.headers.get("signature-input") ?? ""
    expect(input).not.toContain("alg=")
    expect(input).toContain(`keyid="${getDelegateId(link.grant)}"`)
    let accountProofs = 0
    expect(
      await verify(request, {
        onDigest: () => {
          accountProofs += 1
        }
      })
    ).toMatchObject({
      ok: true,
      delegated: true,
      principal: { address: root.address.toLowerCase(), chainId: 1 },
      signer: { keyid: getDelegateId(link.grant) }
    })
    expect(accountProofs).toBe(1)
  })

  test("refuses any alg on an ML-DSA request, its own name included", async () => {
    const signer = await createMlDsaDelegateSigner({
      seed: crypto.getRandomValues(new Uint8Array(32))
    })
    const request = await createDelegatedSignerClient(signer, {
      links: [await rootGrant(signer)]
    }).signRequest("https://api.example/resource", signingOptions)
    const headers = new Headers(request.headers)
    headers.set(
      "signature-input",
      `${headers.get("signature-input")};alg="ML-DSA-44"`
    )
    const candidate = parseSignatureInputHeader(
      headers.get("signature-input") ?? ""
    )[0]
    if (candidate === undefined) throw new Error("Missing candidate.")
    headers.set(
      "signature",
      `${candidate.label}=:${base64Encode(
        await signer.sign(
          createSignatureBaseMinimal({
            request,
            components: candidate.components,
            signatureParamsValue: candidate.signatureParamsValue
          })
        )
      )}:`
    )
    expect(await verify(new Request(request, { headers }))).toEqual({
      ok: false,
      reason: "unsupported_algorithm"
    })
  })

  test("verifies an ML-DSA child proof over EIP-712 B, not D", async () => {
    const signer = await createMlDsaDelegateSigner({
      seed: crypto.getRandomValues(new Uint8Array(32)),
      delegateProfile: "ML-DSA-65"
    })
    const parent = await rootGrant(signer)
    const child: Delegation = {
      ...parent.grant,
      issuer: getDelegateId(parent.grant),
      delegate: `eip155:1:${ethereumDelegate.address.toLowerCase()}`,
      delegateProfile: "erc8128",
      id: `0x${"22".repeat(32)}`,
      remainingDelegations: 1,
      parentGrantHash: hashDelegation(parent.grant)
    }
    const sign = async (bytes: Uint8Array) => {
      const request = await createDelegatedSignerClient(
        {
          address: ethereumDelegate.address,
          chainId: 1,
          signMessage: (message) =>
            ethereumDelegate.signMessage({ message: { raw: message } })
        },
        {
          links: [
            parent,
            { grant: child, signature: bytesToHex(await signer.sign(bytes)) }
          ]
        }
      ).signRequest("https://api.example/resource", signingOptions)
      return verify(request, { policy: { supportedChains: [1] } })
    }
    expect(
      await sign(getDelegationProofMessage(child, revocationAccount))
    ).toMatchObject({
      ok: true,
      signer: { address: ethereumDelegate.address.toLowerCase() }
    })
    const digest = hashDelegation(child, revocationAccount)
    expect(
      await sign(
        Uint8Array.from(digest.slice(2).match(/../g) ?? [], (byte) =>
          Number.parseInt(byte, 16)
        )
      )
    ).toEqual({ ok: false, reason: "bad_grant_signature" })
  })

  test("advertises HTTP Signature Algorithms by alg and ML-DSA under the member without one", () => {
    const advertised = buildAcceptSignatureHeader({
      requestBoundRequired: [],
      allowReplayable: false,
      includeDelegated: true,
      registeredDelegateProfiles: SUPPORTED_REGISTERED_DELEGATE_PROFILES
    })
    expect(advertised).toContain(';alg="ecdsa-p256-sha256"')
    expect(advertised).not.toContain("ML-DSA")
    expect(advertised).toContain('tag="erc8128-delegated"')
  })

  test("rejects delegated signatures when the route is direct-only", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", signingOptions)
    let proofs = 0
    expect(
      await verify(request, {
        policy: { disableDelegatedSignatures: true },
        onDigest: () => {
          proofs += 1
        }
      })
    ).toEqual({ ok: false, reason: "unsupported_delegation" })
    expect(proofs).toBe(0)
  })

  test("enforces registered-profile restrictions before crypto and advertises only accepted profiles", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", signingOptions)
    let cryptoCalls = 0
    let advertised = ""
    expect(
      await verifyRequest({
        request,
        nonceStore: new BoundedMemoryNonceStore(),
        verifyMessage: () => {
          cryptoCalls += 1
          return false
        },
        verifyDigest: () => {
          cryptoCalls += 1
          return false
        },
        setHeaders: (_, value) => {
          advertised = value
        },
        policy: {
          now: () => now,
          delegation: {
            registeredDelegateProfiles: [],
            verifyStatuses: () => []
          }
        }
      })
    ).toEqual({ ok: false, reason: "unsupported_delegate_profile" })
    expect(cryptoCalls).toBe(0)
    expect(advertised).toContain('tag="erc8128-delegated"')
    expect(advertised).not.toContain(";alg=")
  })

  test("runs local application chain policy after grant times and before cryptography", async () => {
    const signer = await p256Signer()
    const fresh = await rootGrant(signer)
    const expired = await rootGrant(signer, {
      validAfter: now - 300,
      validUntil: now - 10
    })
    let policyCalls = 0
    let cryptoCalls = 0
    const policy: VerifyPolicy = {
      delegation: {
        validateChain: () => {
          policyCalls += 1
          return "principal_not_allowed"
        },
        verifyStatuses: () => []
      }
    }
    const freshRequest = await createDelegatedSignerClient(signer, {
      links: [fresh]
    }).signRequest("https://api.example/resource", signingOptions)
    expect(
      await verify(freshRequest, {
        policy,
        onDigest: () => {
          cryptoCalls += 1
        }
      })
    ).toEqual({ ok: false, reason: "principal_not_allowed" })
    expect(policyCalls).toBe(1)
    const expiredRequest = await createDelegatedSignerClient(signer, {
      links: [expired]
    }).signRequest("https://api.example/resource", {
      created: now - 60,
      expires: now - 30
    })
    expect(
      await verify(expiredRequest, {
        policy,
        onDigest: () => {
          cryptoCalls += 1
        }
      })
    ).toEqual({ ok: false, reason: "grant_expired" })
    expect(policyCalls).toBe(1)
    expect(cryptoCalls).toBe(0)
  })

  test("passes every candidate of a request its one field resolution", async () => {
    const signer = await p256Signer()
    const parent = await rootGrant(signer)
    const child: Delegation = {
      ...parent.grant,
      issuer: getDelegateId(parent.grant),
      delegate: `eip155:1:${ethereumDelegate.address.toLowerCase()}`,
      delegateProfile: "erc8128",
      id: `0x${"22".repeat(32)}`,
      remainingDelegations: 1,
      parentGrantHash: hashDelegation(parent.grant)
    }
    const childLink = {
      grant: child,
      signature: bytesToHex(
        await signer.sign(getDelegationProofMessage(child, revocationAccount))
      )
    }
    const client = createDelegatedSignerClient(
      {
        address: ethereumDelegate.address,
        chainId: 1,
        signMessage: (message) =>
          ethereumDelegate.signMessage({ message: { raw: message } })
      },
      { links: [parent, childLink] }
    )
    const signed = await Promise.all(
      ["a", "b", "c"].map((label) =>
        client.signRequest("https://api.example/resource", {
          ...signingOptions,
          label,
          nonce: `candidate-${label}`
        })
      )
    )
    const last = signed[2]
    if (last === undefined) throw new Error("Request fixture is missing.")
    // The earlier candidates carry corrupted signatures; the last one wins.
    const headers = new Headers(last.headers)
    headers.set(
      "signature-input",
      signed.map((request) => request.headers.get("signature-input")).join(", ")
    )
    headers.set(
      "signature",
      signed
        .map((request, index) => {
          const signature = request.headers.get("signature") ?? ""
          return index === signed.length - 1
            ? signature
            : signature.replace(
                /=:([A-Za-z0-9+/])/,
                (_match, first: string) => `=:${first === "A" ? "B" : "A"}`
              )
        })
        .join(", ")
    )
    const resolutions: DelegationFieldResolution[] = []
    expect(
      await verify(new Request(last, { headers }), {
        policy: {
          supportedChains: [1],
          delegation: {
            validateChain: (resolution) => {
              resolutions.push(resolution)
              return undefined
            },
            verifyStatuses: (contexts) => contexts.map(() => "valid")
          }
        }
      })
    ).toMatchObject({ ok: true, label: "c" })
    expect(resolutions).toHaveLength(3)
    expect(new Set(resolutions).size).toBe(1)
    expect(resolutions[0]).toMatchObject({
      chain: {
        chain: { links: [parent, childLink] },
        grantDigests: [
          hashDelegation(parent.grant),
          hashDelegation(child, revocationAccount)
        ]
      },
      delegateIds: [getDelegateId(parent.grant), child.delegate],
      linkSizes: [
        encodeDelegationLink(parent).length,
        encodeDelegationLink(childLink, parent.grant).length
      ]
    })
  })

  test("decodes a delegation field once for every request that sends it", async () => {
    const signer = await createMlDsaDelegateSigner({
      seed: new Uint8Array(32).fill(5)
    })
    const client = createDelegatedSignerClient(signer, {
      links: [await rootGrant(signer, { id: `0x${"55".repeat(32)}` })]
    })
    const resolutions: DelegationFieldResolution[] = []
    const policy: VerifyPolicy = {
      delegation: {
        validateChain: (resolution) => {
          resolutions.push(resolution)
          return undefined
        },
        verifyStatuses: (contexts) => contexts.map(() => "valid")
      }
    }
    for (const nonce of ["first-request", "second-request"]) {
      const request = await client.signRequest("https://api.example/resource", {
        ...signingOptions,
        nonce
      })
      expect(await verify(request, { policy })).toMatchObject({ ok: true })
    }
    expect(resolutions).toHaveLength(2)
    // The second request is answered from the first's frozen resolution.
    expect(resolutions[1]).toBe(resolutions[0])
    expect(Object.isFrozen(resolutions[0]?.chain.chain.links[0]?.grant)).toBe(
      true
    )
  })

  test("checks each request's grant time and statuses on a field decoded before", async () => {
    const signer = await createMlDsaDelegateSigner({
      seed: new Uint8Array(32).fill(6)
    })
    const client = createDelegatedSignerClient(signer, {
      links: [await rootGrant(signer, { id: `0x${"66".repeat(32)}` })]
    })
    const resolutions: DelegationFieldResolution[] = []
    // Signed within the grant, which ends at now + 300; verified at `at`.
    const send = async (
      nonce: string,
      at: number,
      status: "valid" | "revoked"
    ) =>
      verify(
        await client.signRequest("https://api.example/resource", {
          ...signingOptions,
          nonce
        }),
        {
          policy: {
            now: () => at,
            delegation: {
              validateChain: (resolution) => {
                resolutions.push(resolution)
                return undefined
              },
              verifyStatuses: (contexts) => contexts.map(() => status)
            }
          }
        }
      )

    expect(await send("first-request", now, "valid")).toMatchObject({
      ok: true
    })
    expect(await send("revoked-request", now, "revoked")).toMatchObject({
      ok: false,
      reason: "authorization_revoked"
    })
    // The revoked request was answered from the first's resolution.
    expect(resolutions).toHaveLength(2)
    expect(resolutions[1]).toBe(resolutions[0])
    expect(await send("expired-request", now + 301, "valid")).toMatchObject({
      ok: false,
      reason: "grant_expired"
    })
  })

  test("keys replay prevention by the leaf ID across distinct grants", async () => {
    const signer = await p256Signer()
    const store = new BoundedMemoryNonceStore()
    const first = await rootGrant(signer)
    const second = await rootGrant(signer, { id: `0x${"44".repeat(32)}` })
    const requests = await Promise.all(
      [first, second].map((link) =>
        createDelegatedSignerClient(signer, { links: [link] }).signRequest(
          "https://api.example/resource",
          { ...signingOptions, nonce: "shared-nonce" }
        )
      )
    )
    const results = await Promise.all(
      requests.map((request) => verify(request, { nonceStore: store }))
    )
    expect(results.filter(({ ok }) => ok)).toHaveLength(1)
    expect(
      results.filter((result) => !result.ok && result.reason === "nonce_reused")
    ).toHaveLength(1)
  })

  test("invalidates randomized signatures by the shared signer and message hash", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer, {
      maxRequestValiditySeconds: 120
    })
    const client = createDelegatedSignerClient(signer, { links: [link] })
    const options = {
      created: now,
      expires: now + 120,
      nonce: null,
      ttlSeconds: 120
    }
    const first = await client.signRequest(
      "https://api.example/resource",
      options
    )
    const second = await client.signRequest(
      "https://api.example/resource",
      options
    )
    const bases: string[] = []
    const policy: VerifyPolicy = {
      nonce: "optional",
      replayableInvalidated: ({ keyid, messageHash }) => {
        expect(keyid).toBe(getDelegateId(link.grant))
        bases.push(messageHash)
        return bases.length > 1
      }
    }
    expect((await verify(first, { policy })).ok).toBe(true)
    expect(await verify(second, { policy })).toEqual({
      ok: false,
      reason: "signature_invalidated"
    })
    expect(bases[0]).toBe(bases[1])
  })

  test("accepts a replayable request valid for at most 60 seconds without invalidation state", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", {
      ...signingOptions,
      nonce: null
    })
    let invalidationReads = 0
    let statusCalls = 0
    const policy: VerifyPolicy = {
      nonce: "optional",
      replayableInvalidated: () => {
        invalidationReads += 1
        return true
      }
    }
    for (let attempt = 0; attempt < 2; attempt += 1) {
      expect(
        await verify(request.clone(), {
          policy,
          onStatuses: () => {
            statusCalls += 1
          }
        })
      ).toMatchObject({ ok: true, delegated: true, replay: "replayable" })
    }
    expect(invalidationReads).toBe(0)
    // The grant's revocation status is still checked on every request.
    expect(statusCalls).toBe(2)
  })

  test("signs replayable requests within 60 seconds for a destination without invalidation", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer, {
      maxRequestValiditySeconds: 120
    })
    const window = async (invalidation_endpoint?: string) => {
      const request = await createDelegatedSignerClient(
        signer,
        { links: [link] },
        {
          serverConfigs: {
            "https://api.example": {
              ...(invalidation_endpoint === undefined
                ? {}
                : { invalidation_endpoint }),
              route_policies: { default: { nonce: "optional" } }
            }
          }
        }
      ).signRequest("https://api.example/resource", {
        created: now,
        nonce: null,
        ttlSeconds: 120
      })
      const input = request.headers.get("signature-input") ?? ""
      const created = Number(/created=(\d+)/.exec(input)?.[1])
      const expires = Number(/expires=(\d+)/.exec(input)?.[1])
      return expires - created
    }
    expect(await window()).toBe(60)
    expect(await window("https://api.example/invalidate")).toBe(120)
  })

  test("rejects longer replayable requests without invalidation support before proof or registry calls", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer, {
      maxRequestValiditySeconds: 120
    })
    const request = await createDelegatedSignerClient(signer, {
      links: [link]
    }).signRequest("https://api.example/resource", {
      created: now,
      expires: now + 61,
      nonce: null,
      ttlSeconds: 61
    })
    let proofCalls = 0
    let statusCalls = 0
    expect(
      await verify(request, {
        policy: { nonce: "optional" },
        onDigest: () => {
          proofCalls += 1
        },
        onStatuses: () => {
          statusCalls += 1
        }
      })
    ).toEqual({
      ok: false,
      reason: "request_validity_too_long",
      maxValiditySec: 60
    })
    expect(proofCalls).toBe(0)
    expect(statusCalls).toBe(0)
  })

  test("a preference without a document is valid for at most 60 seconds", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer, {
      maxRequestValiditySeconds: 120
    })
    const request = await createDelegatedSignerClient(
      signer,
      { links: [link] },
      { preferReplayable: true, ttlSeconds: 120 }
    ).signRequest("https://api.example/resource", { created: now })
    const [signature] = parseSignatureInputHeader(
      request.headers.get("signature-input") ?? ""
    )
    expect(signature?.params.nonce).toBeUndefined()
    expect(
      (signature?.params.expires ?? 0) - (signature?.params.created ?? 0)
    ).toBe(60)
  })

  test("a preference refused by a single-use verifier is resent once with a nonce", async () => {
    const signer = await p256Signer()
    const link = await rootGrant(signer)
    for (const sendsChallenge of [true, false]) {
      const nonceStore = new BoundedMemoryNonceStore()
      const consume = nonceStore.consume.bind(nonceStore)
      let consumed = 0
      nonceStore.consume = (key, ttlSeconds) => {
        consumed += 1
        return consume(key, ttlSeconds)
      }
      const outcomes: string[] = []
      const fetchImpl: typeof fetch = Object.assign(
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const headers = new Headers()
          const result = await verify(
            input instanceof Request ? input : new Request(input, init),
            {
              nonceStore,
              policy: { nonce: "required" },
              setHeaders: (name, value) => headers.set(name, value)
            }
          )
          outcomes.push(result.ok ? "ok" : result.reason)
          if (result.ok) return new Response("ok")
          if (sendsChallenge) {
            headers.set(
              "www-authenticate",
              formatErc8128Challenge(result.reason)
            )
          }
          return new Response(null, {
            status: formatErc8128ProblemDetails(result).status,
            headers
          })
        },
        { preconnect: () => {} }
      )
      const response = await createDelegatedSignerClient(
        signer,
        { links: [link] },
        { created: now, fetch: fetchImpl, preferReplayable: true }
      ).fetch("https://api.example/resource", {
        method: "POST",
        body: "payload"
      })
      expect(response.status).toBe(200)
      expect(outcomes).toEqual(["nonce_required", "ok"])
      expect(consumed).toBe(1)
    }
  })
})

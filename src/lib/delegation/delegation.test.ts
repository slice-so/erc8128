import { describe, expect, test } from "bun:test"
import { type Hex, hashDomain, hashStruct, recoverAddress } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { BoundedMemoryNonceStore } from "../../stores"
import type {
  Delegation,
  DelegationChain,
  DelegationLink,
  NonceStore
} from "../../types"
import { verifyRequest } from "../../verify"
import { hashEthereumMessage } from "../ecdsa"
import { createSignatureBaseMinimal } from "../engine/createSignatureBase"
import { parseSignatureInputHeader } from "../engine/createSignatureInput"
import { formatErc8128ProblemDetails } from "../problemDetails"
import { bytesToHex } from "../utilities"
import { completeDelegationGrant } from "./createDelegationGrant"
import { createDelegatedSignerClient } from "./delegatedSignerClient"
import { resolveDelegationChain } from "./delegationChain"
import {
  decodeDelegationLink,
  encodeDelegationLink,
  formatDelegationField,
  getDelegationTypedData,
  hashDelegation,
  normalizeAudienceOrigin,
  parseDelegationField
} from "./delegationField"

const root = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000002"
)
const delegateA = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000003"
)
const delegateB = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000004"
)
const delegateC = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000005"
)

const g0Grant: Delegation = {
  issuer: `eip155:1:${root.address.toLowerCase()}`,
  delegate: `eip155:1:${delegateA.address.toLowerCase()}`,
  audiencePermissions: [
    {
      audience: "https://api.example",
      permissions: ["resource:read", "resource:write"]
    },
    { audience: "https://backup.example", permissions: ["resource:read"] }
  ],
  id: `0x${"11".repeat(32)}`,
  epoch: 7,
  validAfter: 1_699_999_000,
  validUntil: 1_700_003_600,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128-eoa",
  remainingDelegations: 2,
  requireNonReplayable: true,
  requiredComponents: ["@authority"],
  parentGrantHash: `0x${"00".repeat(32)}`
}
const g0: DelegationLink = {
  grant: g0Grant,
  signature:
    "0x2f4cca8fd874c4f31933c767552fcb06ea1bb2fb5b169aa81eeea92491c6e287626130a5f664ef1a4eef408ae63f150190a4c4f38f013cdf29f6a5a4e22d2c2f1c"
}
const g1Grant: Delegation = {
  issuer: `eip155:1:${delegateA.address.toLowerCase()}`,
  delegate: `eip155:1:${delegateB.address.toLowerCase()}`,
  audiencePermissions: [
    { audience: "https://api.example", permissions: ["resource:read"] }
  ],
  id: `0x${"22".repeat(32)}`,
  epoch: 3,
  validAfter: 1_699_999_500,
  validUntil: 1_700_001_800,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128-eoa",
  remainingDelegations: 1,
  requireNonReplayable: true,
  requiredComponents: ["@method"],
  parentGrantHash:
    "0xe48128590cbd129cc281f51ffb3f032d698323e9935ed04239bb48dd2e56d5d3"
}
const g1: DelegationLink = {
  grant: g1Grant,
  signature:
    "0x3b189101bd0be7ad478a7e72b0d3df661c8491f70d851f2394f4597229bb40087d3db1bf42766c7d11e65a3e958bb9cc33737b73d9378c355fd61663194ed8ff1c"
}
// Fixed vectors regenerated for the verifier-bound draft domain.
const g0Cbor =
  "0x8d78336569703135353a313a30783262356164356334373935633032363531346638333137633761323135653231386463636436636678336569703135353a313a30783638313365623933363233373265656636323030663362316462633366383139363731636261363982827368747470733a2f2f6170692e6578616d706c65826d7265736f757263653a726561646e7265736f757263653a7772697465827668747470733a2f2f6261636b75702e6578616d706c65816d7265736f757263653a7265616458201111111111111111111111111111111111111111111111111111111111111111071a6553ed181a6553ff10183c026b657263383132382d656f61f5816a40617574686f7269747958412f4cca8fd874c4f31933c767552fcb06ea1bb2fb5b169aa81eeea92491c6e287626130a5f664ef1a4eef408ae63f150190a4c4f38f013cdf29f6a5a4e22d2c2f1c"
const g1Cbor =
  "0x8d78336569703135353a313a30783165666634376263336131306134356434623233306235643130653337373531666536616137313881827368747470733a2f2f6170692e6578616d706c65816d7265736f757263653a7265616458202222222222222222222222222222222222222222222222222222222222222222031a6553ef0c1a6553f808183c016b657263383132382d656f61f58167406d6574686f645820e48128590cbd129cc281f51ffb3f032d698323e9935ed04239bb48dd2e56d5d358413b189101bd0be7ad478a7e72b0d3df661c8491f70d851f2394f4597229bb40087d3db1bf42766c7d11e65a3e958bb9cc33737b73d9378c355fd61663194ed8ff1c"

const signer = (account: typeof delegateA) => ({
  address: account.address,
  chainId: 1,
  signMessage: (message: Uint8Array) =>
    account.signMessage({ message: { raw: message } })
})

const verify = (
  request: Request,
  options: {
    maximumDepth?: number
    routeMaximumDepth?: number
    nonceStore?: NonceStore
    requiredPermissions?: readonly string[]
    statusBatch?: (links: readonly DelegationLink[]) => void
    status?: (
      link: DelegationLink
    ) => "valid" | "revoked" | "epoch-mismatch" | "unavailable"
  } = {}
) =>
  verifyRequest({
    request,
    nonceStore: options.nonceStore ?? new BoundedMemoryNonceStore(),
    policy: {
      now: () => 1_700_000_001,
      clockSkewSec: 30,
      principal: "delegated",
      delegation: {
        ...(options.maximumDepth === undefined
          ? {}
          : { maxChainDepth: options.maximumDepth }),
        requiredPermissions: options.requiredPermissions ?? ["resource:read"],
        verifyStatuses: (contexts) => {
          const links = contexts.map(({ link }) => link)
          options.statusBatch?.(links)
          return links.map((link) => options.status?.(link) ?? "valid")
        }
      },
      ...(options.routeMaximumDepth === undefined
        ? {}
        : {
            authority: {
              audience: "https://api.example",
              maxDepth: options.routeMaximumDepth,
              permissions: ["resource:read"]
            }
          })
    },
    verifyDigest: async ({ address, digest, signature }) =>
      (await recoverAddress({ hash: digest, signature })).toLowerCase() ===
      address.toLowerCase(),
    verifyMessage: () => false
  })

const signedVectorRequest = (
  account: typeof delegateA,
  chain: DelegationChain,
  nonce: string
) =>
  createDelegatedSignerClient(signer(account), chain).signRequest(
    "https://api.example/resource?x=1",
    {
      created: 1_700_000_000,
      expires: 1_700_000_060,
      nonce
    }
  )

describe("EIP-712 Delegation grants", () => {
  test("requires explicit policy for HTTP loopback audiences", () => {
    for (const origin of [
      "http://localhost:3000",
      "http://127.0.0.2:3000",
      "http://[::1]:3000"
    ]) {
      expect(() => normalizeAudienceOrigin(origin)).toThrow()
      expect(
        normalizeAudienceOrigin(origin, { allowLoopbackAudiences: true })
      ).toBe(origin)

      const loopbackLink = {
        ...g0,
        grant: {
          ...g0.grant,
          audiencePermissions: [
            { audience: origin, permissions: ["resource:read"] }
          ]
        }
      }
      expect(() => hashDelegation(loopbackLink.grant)).not.toThrow()
      expect(() => encodeDelegationLink(loopbackLink)).not.toThrow()
      const fieldValue = formatDelegationField({ links: [loopbackLink] })
      expect(() => parseDelegationField(fieldValue)).toThrow()
      expect(
        parseDelegationField(fieldValue, {
          allowLoopbackAudiences: true
        }).chain
      ).toEqual({ links: [loopbackLink] })
    }
  })

  test("matches the fixed grant digests and signatures", async () => {
    const g0TypedData = getDelegationTypedData(g0Grant)
    const g1TypedData = getDelegationTypedData(g1Grant)
    const types = {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" }
      ],
      ...g0TypedData.types
    } as const
    expect(
      hashDomain({
        domain: {
          ...g0TypedData.domain,
          chainId: BigInt(g0TypedData.domain.chainId)
        },
        types
      })
    ).toBe("0x750e55fd02747bf6c01af7a1c954aef9438655a5365f7f0561a007e4e169edfd")
    expect(
      hashStruct({
        data: g0TypedData.message,
        primaryType: g0TypedData.primaryType,
        types
      })
    ).toBe("0xf0d6cbe894222e9e0eca4a7a3ad0ba3dbe6bdf6ee96adb4d9f2bbbf7c69512fd")
    expect(
      hashStruct({
        data: g1TypedData.message,
        primaryType: g1TypedData.primaryType,
        types
      })
    ).toBe("0xa3da51ef511786da52aa78185337a8f05033d0b505e666f15d547dc8b033f755")
    expect(hashDelegation(g0Grant)).toBe(
      "0xe48128590cbd129cc281f51ffb3f032d698323e9935ed04239bb48dd2e56d5d3"
    )
    expect(hashDelegation(g1Grant)).toBe(
      "0xc13ac1770d0addaea13f97cf70638bf28946552059e3a4da6cb3870021aacac1"
    )
    expect(await root.signTypedData(getDelegationTypedData(g0Grant))).toBe(
      g0.signature
    )
    expect(await delegateA.signTypedData(getDelegationTypedData(g1Grant))).toBe(
      g1.signature
    )
  })

  test("matches the independently verified deterministic CBOR links", () => {
    const encodedG0 = encodeDelegationLink(g0)
    const encodedG1 = encodeDelegationLink(g1)
    expect(encodedG0[0]).toBe(0x8d)
    expect(encodedG1[0]).toBe(0x8d)
    expect(encodedG0).toHaveLength(338)
    expect(encodedG1).toHaveLength(262)
    expect(bytesToHex(encodedG0)).toBe(g0Cbor)
    expect(bytesToHex(encodedG1)).toBe(g1Cbor)
    expect(decodeDelegationLink(encodedG0)).toEqual(g0)
    expect(decodeDelegationLink(encodedG1, g0.grant)).toEqual(g1)
    const trailing = new Uint8Array(encodedG0.length + 1)
    trailing.set(encodedG0)
    expect(() => decodeDelegationLink(trailing)).toThrow()
  })

  test("accepts only consecutive ordered byte-sequence members", () => {
    const field = formatDelegationField({ links: [g0, g1] })
    expect(parseDelegationField(field).chain).toEqual({ links: [g0, g1] })
    expect(() => parseDelegationField(field.replace("g1=", "g2="))).toThrow()
    expect(() => parseDelegationField(`${field}, extra=:AA==:`)).toThrow()
  })

  test("resolves recursive attenuation and rejects broadening", () => {
    const resolved = resolveDelegationChain(
      parseDelegationField(formatDelegationField({ links: [g0, g1] }))
    )
    expect(resolved.effectiveAudiences).toEqual(["https://api.example"])
    expect(resolved.effectiveAudiencePermissions).toEqual([
      { audience: "https://api.example", permissions: ["resource:read"] }
    ])
    expect(
      resolved.effectiveRequiredComponents.map(({ name }) => name)
    ).toEqual(["@authority", "@method"])
    const broadened = {
      ...g1,
      grant: { ...g1.grant, maxRequestValiditySeconds: 61 }
    }
    expect(() =>
      resolveDelegationChain(
        parseDelegationField(formatDelegationField({ links: [g0, broadened] }))
      )
    ).toThrow("broadens")
  })
})

describe("Delegated Request Signatures", () => {
  test("signs once before delegating redirects to fetch", async () => {
    const observed: Request[] = []
    let signatures = 0
    const baseSigner = signer(delegateA)
    const fetchImpl: typeof fetch = Object.assign(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const request =
          input instanceof Request ? input : new Request(input, init)
        observed.push(request.clone())
        return new Response(null, {
          status: 307,
          headers: { location: "https://outside.example/continued" }
        })
      },
      { preconnect: () => {} }
    )
    const client = createDelegatedSignerClient(
      {
        ...baseSigner,
        signMessage: async (message: Uint8Array) => {
          signatures += 1
          return baseSigner.signMessage(message)
        }
      },
      { links: [g0] },
      {
        created: 1_700_000_000,
        expires: 1_700_000_060,
        fetch: fetchImpl,
        nonce: "delegated-single-signature"
      }
    )

    const response = await client.fetch(
      new Request("https://api.example/start", { redirect: "follow" })
    )

    expect(response.status).toBe(307)
    expect(signatures).toBe(1)
    expect(observed).toHaveLength(1)
    expect(observed[0]?.url).toBe("https://api.example/start")
    expect(observed[0]?.redirect).toBe("follow")
  })

  test("merges signing defaults with the complete route policy", async () => {
    const client = createDelegatedSignerClient(
      signer(delegateA),
      { links: [g0] },
      {
        components: ["x-default"],
        created: 1_700_000_000,
        expires: 1_700_000_045,
        nonce: "delegated-default-nonce",
        serverConfigs: {
          "https://api.example": {
            max_validity_sec: 50,
            route_policies: {
              "/resource": {
                required_components: ["x-route"],
                required_components_when_present: ["x-present", "x-absent"],
                content_digest: "required",
                max_validity_sec: 30,
                replay: "non-replayable"
              }
            }
          }
        }
      }
    )
    const request = await client.signRequest("https://api.example/resource", {
      method: "POST",
      headers: {
        "content-digest":
          "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        "x-default": "default",
        "x-present": "present",
        "x-route": "route"
      },
      body: "payload"
    })
    const [signature] = parseSignatureInputHeader(
      request.headers.get("signature-input") ?? ""
    )

    expect(signature?.params).toMatchObject({
      created: 1_700_000_000,
      expires: 1_700_000_030,
      nonce: "delegated-default-nonce"
    })
    expect(signature?.components.map(({ name }) => name)).toEqual(
      expect.arrayContaining([
        "x-default",
        "x-present",
        "x-route",
        "content-digest"
      ])
    )
    expect(signature?.components.map(({ name }) => name)).not.toContain(
      "x-absent"
    )
    expect(request.headers.get("content-digest")).not.toBe(
      "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"
    )
  })

  test("matches and verifies the one-link fixed request vector", async () => {
    const request = await signedVectorRequest(
      delegateA,
      { links: [g0] },
      "ASNFZ4mrze8QMlR2mLrc_g"
    )
    expect(request.headers.get("signature-input")).toBe(
      'request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="ASNFZ4mrze8QMlR2mLrc_g";keyid="eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69";tag="erc8128-delegated"'
    )
    expect(request.headers.get("signature")).toBe(
      "request=:aZuojOLxuAVTBh3NtrPn67s0IHF7OZiCmxsTc2IbQ39UKGT99JIFH3zyKUwKGGdzqKR3Ar1HBb96kbZ9ZeMZzhs=:"
    )
    const candidate = parseSignatureInputHeader(
      request.headers.get("signature-input") ?? ""
    )[0]
    if (candidate === undefined)
      throw new Error("Request candidate is missing.")
    const signatureBase = createSignatureBaseMinimal({
      request,
      components: candidate.components,
      signatureParamsValue: candidate.signatureParamsValue
    })
    expect(signatureBase).toHaveLength(826)
    expect(bytesToHex(hashEthereumMessage(signatureBase))).toBe(
      "0x5aa7a8f3f01bbde94cda95b45e6c5ed1c291bff4ce461df636f645ecb8444c25"
    )
    expect(request.headers.get("signature-input")).not.toContain(
      "authorization="
    )
    const result = await verify(request)
    expect(result).toMatchObject({
      ok: true,
      delegated: true,
      principal: { address: root.address.toLowerCase(), chainId: 1 },
      signer: { address: delegateA.address.toLowerCase(), chainId: 1 },
      delegationIds: [g0.grant.id]
    })
  })

  test("matches and verifies the depth-two fixed request vector", async () => {
    const request = await signedVectorRequest(
      delegateB,
      { links: [g0, g1] },
      "RERERERERERERERERERERA"
    )
    expect(request.headers.get("signature")).toBe(
      "request=:l5t+b+MAJHPjacakenliySvdPxR+9+/pIayBOsZ50GAkfu5Yp5LbTYE/2Yt0JwVISuLxxjQ4xJvIThUUQNgzgRw=:"
    )
    const candidate = parseSignatureInputHeader(
      request.headers.get("signature-input") ?? ""
    )[0]
    if (candidate === undefined)
      throw new Error("Request candidate is missing.")
    const signatureBase = createSignatureBaseMinimal({
      request,
      components: candidate.components,
      signatureParamsValue: candidate.signatureParamsValue
    })
    expect(signatureBase).toHaveLength(1_185)
    expect(bytesToHex(hashEthereumMessage(signatureBase))).toBe(
      "0xf1e8782ed46ea435727e00036310ad53ba04cf2b0da88c05e8671b92f4501dae"
    )
    const result = await verify(request)
    expect(result).toMatchObject({
      ok: true,
      delegated: true,
      principal: { address: root.address.toLowerCase(), chainId: 1 },
      signer: { address: delegateB.address.toLowerCase(), chainId: 1 },
      delegationIds: [g0.grant.id, g1.grant.id]
    })
  })

  test("enforces depth, permissions, and every link's status", async () => {
    const request = await signedVectorRequest(
      delegateB,
      { links: [g0, g1] },
      "RERERERERERERERERERERA"
    )
    const tooLong = await verify(request, { maximumDepth: 1 })
    expect(tooLong).toEqual({
      ok: false,
      reason: "delegation_chain_too_long"
    })
    if (tooLong.ok) throw new Error("Expected depth failure.")
    expect(formatErc8128ProblemDetails(tooLong).status).toBe(400)

    const insufficient = await verify(request, {
      requiredPermissions: ["resource:write"]
    })
    expect(insufficient).toEqual({
      ok: false,
      reason: "insufficient_permissions"
    })
    if (insufficient.ok) throw new Error("Expected permission failure.")
    expect(formatErc8128ProblemDetails(insufficient).status).toBe(403)

    const revoked = await verify(request, {
      status: (link) => (link.grant.id === g1.grant.id ? "revoked" : "valid")
    })
    expect(revoked).toEqual({ ok: false, reason: "authorization_revoked" })
    if (revoked.ok) throw new Error("Expected revocation failure.")
    expect(formatErc8128ProblemDetails(revoked).status).toBe(401)
  })

  test("checks revocation and epoch state across a derived three-link chain", async () => {
    const g2Grant: Delegation = {
      ...g1Grant,
      issuer: `eip155:1:${delegateB.address.toLowerCase()}`,
      delegate: `eip155:1:${delegateC.address.toLowerCase()}`,
      id: `0x${"33".repeat(32)}`,
      epoch: 5,
      remainingDelegations: 0,
      validAfter: 1_699_999_600,
      validUntil: 1_700_001_200,
      requiredComponents: [],
      parentGrantHash: hashDelegation(g1Grant)
    }
    const g2: DelegationLink = {
      grant: g2Grant,
      signature: await delegateB.signTypedData(getDelegationTypedData(g2Grant))
    }
    const request = await signedVectorRequest(
      delegateC,
      { links: [g0, g1, g2] },
      "three-link-derived-vector"
    )

    const statusBatches: string[][] = []
    expect(
      (
        await verify(request.clone(), {
          statusBatch: (links) =>
            statusBatches.push(links.map(({ grant }) => grant.id))
        })
      ).ok
    ).toBe(true)
    expect(statusBatches).toEqual([[g0.grant.id, g1.grant.id, g2.grant.id]])

    const routeLimited = await verify(request.clone(), {
      maximumDepth: 4,
      routeMaximumDepth: 2
    })
    expect(routeLimited).toEqual({
      ok: false,
      reason: "delegation_chain_too_long"
    })
    if (routeLimited.ok) throw new Error("Expected route depth failure.")
    expect(formatErc8128ProblemDetails(routeLimited).status).toBe(400)

    const restrictedSigner = createDelegatedSignerClient(
      signer(delegateC),
      { links: [g0, g1, g2] },
      {
        serverConfigs: {
          "https://api.example": {
            delegation: { max_depth: 4, registry_chains: ["eip155:1"] },
            route_policies: { default: { max_depth: 2 } }
          }
        }
      }
    )
    await expect(
      restrictedSigner.signRequest("https://api.example/resource", {
        created: 1_700_000_000,
        expires: 1_700_000_060,
        nonce: "route-depth-limited"
      })
    ).rejects.toMatchObject({ code: "DELEGATION_CHAIN_TOO_LONG" })

    expect(
      await verify(request.clone(), {
        status: (link) => (link.grant.id === g1.grant.id ? "revoked" : "valid")
      })
    ).toEqual({ ok: false, reason: "authorization_revoked" })
    expect(
      await verify(request.clone(), {
        status: (link) =>
          link.grant.id === g1.grant.id ? "epoch-mismatch" : "valid"
      })
    ).toEqual({ ok: false, reason: "authorization_epoch_mismatch" })
  })

  test("lets a later delegated candidate win without consuming the failed nonce", async () => {
    const bad = await signedVectorRequest(
      delegateA,
      { links: [g0] },
      "delegated-failed-candidate"
    )
    const good = await createDelegatedSignerClient(signer(delegateA), {
      links: [g0]
    }).signRequest("https://api.example/resource?x=1", {
      created: 1_700_000_000,
      expires: 1_700_000_060,
      label: "later",
      nonce: "delegated-later-winner"
    })
    const corrupted = (bad.headers.get("signature") ?? "").replace(
      /:([A-Za-z0-9+/])/,
      (_match, first: string) => `:${first === "A" ? "B" : "A"}`
    )
    const headers = new Headers(good.headers)
    headers.set(
      "signature-input",
      `${bad.headers.get("signature-input")}, ${good.headers.get("signature-input")}`
    )
    headers.set("signature", `${corrupted}, ${good.headers.get("signature")}`)
    const nonceStore = new BoundedMemoryNonceStore()

    expect(
      (await verify(new Request(good, { headers }), { nonceStore })).ok
    ).toBe(true)
    expect((await verify(bad, { nonceStore })).ok).toBe(true)
  })

  test("verifies proofs leaf-to-root and consumes the nonce last", async () => {
    const request = await signedVectorRequest(
      delegateB,
      { links: [g0, g1] },
      "RERERERERERERERERERERA"
    )
    const order: string[] = []
    let nonceConsumes = 0
    const result = await verifyRequest({
      request,
      nonceStore: {
        consume: async () => {
          nonceConsumes += 1
          return true
        }
      },
      policy: {
        now: () => 1_700_000_001,
        clockSkewSec: 30,
        delegation: {
          requiredPermissions: ["resource:read"],
          verifyStatuses: (contexts) =>
            contexts.map(({ link }) => {
              order.push(`status:${link.grant.id}`)
              return "valid"
            })
        }
      },
      verifyDigest: async ({ digest }) => {
        order.push(`proof:${digest}`)
        return digest !== hashDelegation(g0.grant)
      },
      verifyMessage: () => false
    })
    expect(result).toEqual({ ok: false, reason: "bad_grant_signature" })
    // The parent grants the intermediate issuer strict local EOA verification.
    expect(order).toEqual([`proof:${hashDelegation(g0.grant)}`])
    expect(nonceConsumes).toBe(0)
  })

  test("a signed chain builder embeds the EIP-712 proof only", async () => {
    const prepared = {
      grant: g0Grant,
      digest: hashDelegation(g0Grant),
      typedData: getDelegationTypedData(g0Grant)
    }
    const link = completeDelegationGrant(
      prepared,
      (await root.signTypedData(prepared.typedData)) as Hex
    )
    expect(link).toEqual(g0)
    expect(Object.keys(link).sort()).toEqual(["grant", "signature"])
  })
})

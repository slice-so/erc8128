import { describe, expect, test } from "bun:test"
import { type Hex, hashDomain, hashStruct, recoverAddress } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { signRequest } from "../../sign"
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
  audienceScopes: [
    {
      audience: "https://api.example",
      scopes: ["resource:read", "resource:write"]
    },
    { audience: "https://backup.example", scopes: ["resource:read"] }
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
    "0x18ec6f90b4a58fb9ea3a389accd20b22fcf3c7912beaa0e3b760b4d04306f1b53e68a8e1a674fea5d7ef33dd99bd43d02abaa43137ab0d9ef255bd081e01b4291b"
}
const g1Grant: Delegation = {
  issuer: `eip155:1:${delegateA.address.toLowerCase()}`,
  delegate: `eip155:1:${delegateB.address.toLowerCase()}`,
  audienceScopes: [
    { audience: "https://api.example", scopes: ["resource:read"] }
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
    "0x2eb367345c88e81888af6089940e946533ae6059f1c781369a29b7405b378620"
}
const g1: DelegationLink = {
  grant: g1Grant,
  signature:
    "0x3dbca150c5f8a0890473d835db1a0fec9a2c2d0b27d3a37ccc57e497be9013520bbe53a75c69817b8a04c21a3fcc5832d67095c964fa197f1cb1569eab129d0d1b"
}
// Fixed vectors regenerated for the verifier-bound draft domain.
const g0Cbor =
  "0x8d78336569703135353a313a30783262356164356334373935633032363531346638333137633761323135653231386463636436636678336569703135353a313a30783638313365623933363233373265656636323030663362316462633366383139363731636261363982827368747470733a2f2f6170692e6578616d706c65826d7265736f757263653a726561646e7265736f757263653a7772697465827668747470733a2f2f6261636b75702e6578616d706c65816d7265736f757263653a7265616458201111111111111111111111111111111111111111111111111111111111111111071a6553ed181a6553ff10183c026b657263383132382d656f61f5816a40617574686f72697479584118ec6f90b4a58fb9ea3a389accd20b22fcf3c7912beaa0e3b760b4d04306f1b53e68a8e1a674fea5d7ef33dd99bd43d02abaa43137ab0d9ef255bd081e01b4291b"
const g1Cbor =
  "0x8d78336569703135353a313a30783165666634376263336131306134356434623233306235643130653337373531666536616137313881827368747470733a2f2f6170692e6578616d706c65816d7265736f757263653a7265616458202222222222222222222222222222222222222222222222222222222222222222031a6553ef0c1a6553f808183c016b657263383132382d656f61f58167406d6574686f6458202eb367345c88e81888af6089940e946533ae6059f1c781369a29b7405b37862058413dbca150c5f8a0890473d835db1a0fec9a2c2d0b27d3a37ccc57e497be9013520bbe53a75c69817b8a04c21a3fcc5832d67095c964fa197f1cb1569eab129d0d1b"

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
    requiredScopes?: readonly string[]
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
      delegation: {
        ...(options.maximumDepth === undefined
          ? {}
          : { maxChainDepth: options.maximumDepth }),
        verifyStatuses: (contexts) => {
          const links = contexts.map(({ link }) => link)
          options.statusBatch?.(links)
          return links.map((link) => options.status?.(link) ?? "valid")
        }
      },
      authority: {
        ...(options.routeMaximumDepth === undefined
          ? {}
          : { audience: "https://api.example" }),
        scopes: [...(options.requiredScopes ?? ["resource:read"])]
      },
      ...(options.routeMaximumDepth === undefined
        ? {}
        : { maxDelegationDepth: options.routeMaximumDepth })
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
          audienceScopes: [{ audience: origin, scopes: ["resource:read"] }]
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
    ).toBe("0xbfa3ef2ffa516b4a513d3dc11b82f54744ff269a42a518551a62fd138e3c34d4")
    expect(
      hashStruct({
        data: g0TypedData.message,
        primaryType: g0TypedData.primaryType,
        types
      })
    ).toBe("0x585eb4ef34d6b8eee793dca2c929ea24f2f339928eedcaedfcc6470fec5cd4b3")
    expect(
      hashStruct({
        data: g1TypedData.message,
        primaryType: g1TypedData.primaryType,
        types
      })
    ).toBe("0x2e275b47b3205bed22ceba7de7fb61286feaf2f2b35662ca1e04bb5cfb59d626")
    expect(hashDelegation(g0Grant)).toBe(
      "0x2eb367345c88e81888af6089940e946533ae6059f1c781369a29b7405b378620"
    )
    expect(hashDelegation(g1Grant)).toBe(
      "0x9bfc92f42443547ff12d0d009d52e25863514cd919442ce737effbfa09b3c157"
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
    expect(resolved.effectiveAudienceScopes).toEqual([
      { audience: "https://api.example", scopes: ["resource:read"] }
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
                max_validity_sec: 30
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

  test("accepts the principal's own signature wherever a delegated one is (ERC-8395)", async () => {
    const verifyAs = (
      request: Request,
      disableDelegatedSignatures: boolean | undefined
    ) =>
      verifyRequest({
        request,
        nonceStore: new BoundedMemoryNonceStore(),
        policy: {
          now: () => 1_700_000_001,
          clockSkewSec: 30,
          ...(disableDelegatedSignatures === undefined
            ? {}
            : { disableDelegatedSignatures }),
          authority: { scopes: ["resource:read"] },
          delegation: {
            verifyStatuses: (contexts) => contexts.map(() => "valid" as const)
          }
        },
        verifyDigest: async ({ address, digest, signature }) =>
          (await recoverAddress({ hash: digest, signature })).toLowerCase() ===
          address.toLowerCase(),
        verifyMessage: () => false
      })
    const delegated = () =>
      signedVectorRequest(delegateA, { links: [g0] }, "ASNFZ4mrze8QMlR2mLrc_g")
    // The grant's own issuer, signing for itself.
    const direct = () =>
      signRequest(
        "https://api.example/resource?x=1",
        { ...signer(root), accountMode: "eoa" },
        {
          created: 1_700_000_000,
          expires: 1_700_000_060,
          nonce: "ZGlyZWN0LW5vbmNlLTAx"
        }
      )
    // By default (and with `false`): both kinds.
    for (const disabled of [undefined, false] as const) {
      expect(await verifyAs(await delegated(), disabled)).toMatchObject({
        ok: true,
        delegated: true
      })
      expect(await verifyAs(await direct(), disabled)).toMatchObject({
        ok: true,
        delegated: false,
        principal: { address: root.address.toLowerCase() }
      })
    }
    // The principal's own signature comes back with the base it signed, so
    // an application can tell which of the Account's keys signed.
    const accepted = await verifyAs(await direct(), undefined)
    if (!accepted.ok || accepted.delegated) throw new Error("Not direct.")
    expect(
      await recoverAddress({
        hash: bytesToHex(hashEthereumMessage(accepted.signatureBase)),
        signature: accepted.signature
      })
    ).toBe(root.address)
    // Disabling delegated signatures narrows a route to the principal's own,
    // which the rule allows: it binds only routes that take delegated ones.
    expect(await verifyAs(await direct(), true)).toMatchObject({
      ok: true,
      delegated: false
    })
    expect(await verifyAs(await delegated(), true)).toMatchObject({
      ok: false,
      reason: "unsupported_delegation"
    })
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
      "request=:+s7Ag8pBpYsf76mSs/8XOLi2aiGD0iqRsKT9LnKejt5FsSqALyDkoIxvQO4nmTIC0y997fMWMbY21s8fAp1DoBs=:"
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
      "0xa83066be20c75ff394022784ea52b29379daa666c641f4c680e78ead0471c2fa"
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
      "request=:jWSeh0et5RDGPFgLZ6zr0Gs0DL8rtiPVm7OJFG+tM5h3S1C7aW5FIJQIaRj81NKvSHazGfQAFYsoJfn8eCYpkxs=:"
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
      "0x635a35b75aaeb8f1f3eccba13d8f3a1df42aa4ed2eb57a3dc234bae49b6491ec"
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

  test("enforces depth, scopes, and every link's status", async () => {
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
      requiredScopes: ["resource:write"]
    })
    expect(insufficient).toEqual({
      ok: false,
      reason: "insufficient_scope"
    })
    if (insufficient.ok) throw new Error("Expected scope failure.")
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
        authority: { scopes: ["resource:read"] },
        delegation: {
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

describe("Delegated replay decisions", () => {
  const timing = { created: 1_700_000_000, expires: 1_700_000_060 }
  const nonceOf = (request: Request) =>
    parseSignatureInputHeader(request.headers.get("signature-input") ?? "")[0]
      ?.params.nonce
  const reusableLink = async (): Promise<DelegationLink> => {
    const grant = {
      ...g0Grant,
      id: `0x${"55".repeat(32)}`,
      requireNonReplayable: false
    } satisfies Delegation
    return {
      grant,
      signature: await root.signTypedData(getDelegationTypedData(grant))
    }
  }
  const stub = (responses: Response[]) => {
    const calls: Request[] = []
    const fetchImpl: typeof fetch = Object.assign(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        calls.push(input instanceof Request ? input : new Request(input, init))
        return responses[calls.length - 1] ?? new Response("ok")
      },
      { preconnect: () => {} }
    )
    return { calls, fetch: fetchImpl }
  }

  test("a preference under a single-use grant signs with a nonce", async () => {
    const client = createDelegatedSignerClient(
      signer(delegateA),
      { links: [g0] },
      { ...timing, preferReplayable: true }
    )
    const request = await client.signRequest("https://api.example/resource")
    expect(nonceOf(request)).toBeDefined()
    expect((await verify(request)).ok).toBe(true)
  })

  test("an explicit nonce-less request under a single-use grant still throws", async () => {
    const perCall = createDelegatedSignerClient(
      signer(delegateA),
      { links: [g0] },
      { ...timing, preferReplayable: true }
    )
    for (const options of [{ nonce: null }, { replayable: true }]) {
      await expect(
        perCall.signRequest("https://api.example/resource", options)
      ).rejects.toThrow("Delegation requires non-replayable requests.")
    }
    for (const defaults of [{ nonce: null }, { replayable: true }]) {
      await expect(
        createDelegatedSignerClient(
          signer(delegateA),
          { links: [g0] },
          { ...timing, ...defaults }
        ).signRequest("https://api.example/resource")
      ).rejects.toThrow("Delegation requires non-replayable requests.")
    }
  })

  test("fetch resends once with a nonce, one delegation field and the same label", async () => {
    const link = await reusableLink()
    const { calls, fetch } = stub([
      new Response(null, {
        status: 401,
        headers: {
          "www-authenticate": 'ERC8128 error="replayable_not_allowed"'
        }
      })
    ])
    const response = await createDelegatedSignerClient(
      signer(delegateA),
      { links: [link] },
      { ...timing, fetch, preferReplayable: true }
    ).fetch("https://api.example/resource", { method: "POST", body: "payload" })

    expect(response.status).toBe(200)
    expect(calls).toHaveLength(2)
    expect(nonceOf(calls[0] as Request)).toBeUndefined()
    expect(nonceOf(calls[1] as Request)).toBeDefined()
    for (const call of calls) {
      expect(call.headers.get("erc-8128-delegation")).toBe(
        formatDelegationField({ links: [link] })
      )
      expect(
        parseSignatureInputHeader(
          call.headers.get("signature-input") ?? ""
        ).map(({ label }) => label)
      ).toEqual(["request"])
    }
    expect(await (calls[1] as Request).clone().text()).toBe("payload")
    expect((await verify(calls[1] as Request)).ok).toBe(true)
  })

  test("fetch keeps the Content-Type a body implies on both sends", async () => {
    const link = await reusableLink()
    const form = new FormData()
    form.set("field", "value")
    for (const body of [form, new URLSearchParams({ q: "1" })]) {
      const input = new Request("https://api.example/resource", {
        method: "POST",
        body
      })
      const contentType = new Request(input.clone()).headers.get("content-type")
      const { calls, fetch } = stub([
        new Response(null, {
          status: 401,
          headers: { "www-authenticate": 'ERC8128 error="nonce_required"' }
        })
      ])
      await createDelegatedSignerClient(
        signer(delegateA),
        { links: [link] },
        { ...timing, fetch, preferReplayable: true }
      ).fetch(input)
      expect(contentType).not.toBeNull()
      expect(calls).toHaveLength(2)
      for (const call of calls) {
        expect(call.headers.get("content-type")).toBe(contentType)
        expect(
          parseSignatureInputHeader(
            call.headers.get("signature-input") ?? ""
          )[0]?.components.map(({ name }) => name)
        ).toContain("content-type")
      }
    }
  })

  test("uses the client's nonce whenever the request takes one", async () => {
    const client = createDelegatedSignerClient(
      signer(delegateA),
      { links: [g0] },
      { ...timing, nonce: async () => "issued-nonce" }
    )
    expect(
      nonceOf(
        await client.signRequest("https://api.example/resource", {
          replayable: false
        })
      )
    ).toBe("issued-nonce")
    expect(
      nonceOf(
        await client.signRequest("https://api.example/resource", {
          nonce: "given"
        })
      )
    ).toBe("given")
  })

  test("the Accept-Signature fallback reads only delegated offers", async () => {
    const link = await reusableLink()
    const offer = (tag: string, extra = "") =>
      `sig=("@scheme" "@authority" "@method" "@path" "@query"${extra});keyid;created;expires;tag="${tag}";nonce`
    for (const [acceptSignature, attempts] of [
      [offer("erc8128"), 1],
      [offer("erc8128-delegated", ' "erc-8128-delegation";sf'), 2]
    ] as const) {
      const { calls, fetch } = stub([
        new Response(null, {
          status: 401,
          headers: { "accept-signature": acceptSignature }
        })
      ])
      await createDelegatedSignerClient(
        signer(delegateA),
        { links: [link] },
        { ...timing, fetch, preferReplayable: true }
      ).fetch("https://api.example/resource")
      expect(calls).toHaveLength(attempts)
    }
  })
})

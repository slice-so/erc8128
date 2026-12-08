import { describe, expect, test } from "bun:test"
import {
  concatHex,
  hashDomain,
  hashStruct,
  hashTypedData,
  recoverAddress
} from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { BoundedMemoryNonceStore } from "../../stores"
import type {
  AccountIdentity,
  AudienceScope,
  Delegation,
  DelegationChain,
  DelegationLink,
  RegisteredDelegateSigner,
  VerifyPolicy
} from "../../types"
import { verifyRequest } from "../../verify"
import { Erc8128Error } from "../Erc8128Error"
import { createUniversalAccountVerifier } from "../universalAccountVerification"
import { bytesToHex } from "../utilities"
import { getAudienceScopes } from "./audienceScopes"
import { encodeDelegationLinkCbor } from "./cbor"
import { buildDelegationGrant } from "./createDelegationGrant"
import { createDelegatedSignerClient } from "./delegatedSignerClient"
import { getDelegateId } from "./delegateProfile"
import { resolveDelegationChain } from "./delegationChain"
import {
  DELEGATION_TYPES,
  decodeDelegationLink,
  encodeDelegationLink,
  formatDelegationField,
  getDelegationProofMessage,
  getDelegationTypedData,
  hashDelegation,
  hashDelegationStruct,
  parseDelegationField,
  validateDelegationStructure
} from "./delegationField"
import { q2Grant } from "./profileFixtures"

// Ethereum delegates are verified as Accounts; these have no code.
const noCodeAccounts = createUniversalAccountVerifier({
  getCode: async () => "0x" as const,
  verifySmartAccount: async () => false
})

const root = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000002"
)
const delegateA = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000003"
)
const delegateB = privateKeyToAccount(
  "0x0000000000000000000000000000000000000000000000000000000000000004"
)

const api = "https://api.example"
const backup = "https://backup.example"

const rootGrant = (audienceScopes: AudienceScope[]): Delegation => ({
  issuer: `eip155:1:${root.address.toLowerCase()}`,
  delegate: `eip155:1:${delegateA.address.toLowerCase()}`,
  audienceScopes,
  id: `0x${"11".repeat(32)}`,
  epoch: 7,
  validAfter: 1_699_999_000,
  validUntil: 1_700_003_600,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128",
  remainingDelegations: 2,
  requiredComponents: ["@authority"],
  parentGrantHash: `0x${"00".repeat(32)}`
})

const childGrant = (
  parent: Delegation,
  audienceScopes: AudienceScope[]
): Delegation => ({
  issuer: parent.delegate,
  delegate: `eip155:1:${delegateB.address.toLowerCase()}`,
  audienceScopes,
  id: `0x${"22".repeat(32)}`,
  epoch: 3,
  validAfter: 1_699_999_500,
  validUntil: 1_700_001_800,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128",
  remainingDelegations: 1,
  requiredComponents: [],
  parentGrantHash: hashDelegation(parent)
})

const unsigned = (grant: Delegation): DelegationLink => ({
  grant,
  signature: `0x${"01".repeat(65)}`
})

const resolve = (...grants: Delegation[]) =>
  resolveDelegationChain({
    chain: { links: grants.map(unsigned) },
    fieldValue: ""
  })

const sign = async (
  grant: Delegation,
  issuer: typeof root
): Promise<DelegationLink> => ({
  grant,
  signature: await issuer.signTypedData(getDelegationTypedData(grant))
})

const signer = (account: typeof delegateA) => ({
  address: account.address,
  chainId: 1,
  signMessage: (message: Uint8Array) =>
    account.signMessage({ message: { raw: message } })
})

const request = (
  account: typeof delegateA | RegisteredDelegateSigner,
  chain: DelegationChain,
  nonce: string,
  url = `${api}/resource`
) =>
  createDelegatedSignerClient(
    "delegateProfile" in account ? account : signer(account),
    chain
  ).signRequest(url, {
    created: 1_700_000_000,
    expires: 1_700_000_060,
    nonce
  })

/** The same signed request presented at another origin. */
const retarget = (signed: Request, origin: string) =>
  new Request(`${origin}/resource`, {
    headers: signed.headers,
    method: signed.method
  })

const verifyWith = (
  signed: Request,
  {
    requiredScopes = ["resource:read"],
    scopesSupported,
    ...policy
  }: Omit<VerifyPolicy, "delegation"> & {
    requiredScopes?: readonly string[]
    scopesSupported?: boolean
  } = {}
) =>
  verifyRequest({
    request: signed,
    nonceStore: new BoundedMemoryNonceStore(),
    policy: {
      now: () => 1_700_000_001,
      clockSkewSec: 30,
      ...policy,
      authority: {
        ...policy.authority,
        scopes: [...requiredScopes, ...(policy.authority?.scopes ?? [])]
      },
      delegation: {
        ...(scopesSupported === undefined ? {} : { scopesSupported }),
        verifyStatuses: (contexts) => contexts.map(() => "valid" as const)
      }
    },
    verifyDigest: async ({ address, digest, signature }) =>
      (await recoverAddress({ hash: digest, signature })).toLowerCase() ===
      address.toLowerCase(),
    verifyMessage: noCodeAccounts
  })

const verify = (
  signed: Request,
  requiredScopes: readonly string[] = ["resource:read"],
  scopesSupported?: boolean
) => verifyWith(signed, { requiredScopes, scopesSupported })

async function p256Signer(): Promise<RegisteredDelegateSigner> {
  const key = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  )
  const jwk = await crypto.subtle.exportKey("jwk", key.publicKey)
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

const errorCode = (operation: () => unknown) => {
  try {
    operation()
  } catch (error) {
    return error instanceof Erc8128Error ? error.code : "other"
  }
  return undefined
}

describe("per-Audience scopes", () => {
  test("reads the tokens of one Audience's entry", () => {
    const audienceScopes = [
      { audience: api, scopes: ["orders:read", "orders:write"] },
      { audience: backup, scopes: [] }
    ]
    expect(getAudienceScopes(audienceScopes, api)).toEqual([
      "orders:read",
      "orders:write"
    ])
    expect(getAudienceScopes(audienceScopes, backup)).toEqual([])
    expect(getAudienceScopes(audienceScopes, "https://other.example")).toBe(
      null
    )
    // A copy: callers may sort or extend it without touching the grant.
    getAudienceScopes(audienceScopes, api)?.push("orders:admin")
    expect(audienceScopes[0]?.scopes).toEqual(["orders:read", "orders:write"])
  })

  test("requires non-empty entries with distinct canonical Audiences and Token scopes", () => {
    const valid = rootGrant([
      { audience: api, scopes: ["resource:read"] },
      { audience: backup, scopes: [] }
    ])
    expect(() => validateDelegationStructure(valid)).not.toThrow()
    const invalid: [AudienceScope[], string][] = [
      [[], "PARSE_ERROR"],
      [
        [
          { audience: api, scopes: ["resource:read"] },
          { audience: api, scopes: ["resource:write"] }
        ],
        "PARSE_ERROR"
      ],
      [[{ audience: api, scopes: ["not a token"] }], "PARSE_ERROR"],
      [[{ audience: api, scopes: ["9lives"] }], "PARSE_ERROR"],
      [[{ audience: api, scopes: [""] }], "PARSE_ERROR"],
      [[{ audience: `${api}/`, scopes: [] }], "INVALID_OPTIONS"],
      [[{ audience: "http://api.example", scopes: [] }], "INVALID_OPTIONS"],
      [[{ audience: "https://API.example", scopes: [] }], "INVALID_OPTIONS"],
      [
        Array.from({ length: 33 }, (_, index) => ({
          audience: `https://host${index}.example`,
          scopes: []
        })),
        "DELEGATION_TOO_LARGE"
      ],
      [
        Array.from({ length: 2 }, (_, host) => ({
          audience: `https://host${host}.example`,
          scopes: Array.from({ length: 65 }, (_, i) => `scope${i}:read`)
        })),
        "DELEGATION_TOO_LARGE"
      ]
    ]
    for (const [audienceScopes, code] of invalid) {
      expect(
        errorCode(() => validateDelegationStructure(rootGrant(audienceScopes)))
      ).toBe(code)
    }
    expect(
      errorCode(() =>
        validateDelegationStructure(
          rootGrant([
            {
              audience: api,
              scopes: ["resource:read"],
              extra: true
            } as AudienceScope
          ])
        )
      )
    ).toBe("PARSE_ERROR")
    // On the wire, a repeated Audience fails parsing, before cryptography.
    const duplicate = rootGrant([
      { audience: api, scopes: [] },
      { audience: api, scopes: [] }
    ])
    const bytes = encodeDelegationLinkCbor(unsigned(duplicate))
    expect(() =>
      parseDelegationField(`g0=:${Buffer.from(bytes).toString("base64")}:`)
    ).toThrow("each audience once")
  })

  test("builds canonical order, while verifiers accept and preserve any signed order", () => {
    const prepared = buildDelegationGrant({
      issuer: { address: root.address, chainId: 1 },
      delegate: { address: delegateA.address, chainId: 1 },
      audienceScopes: [
        { audience: backup, scopes: ["b:read", "a:read", "b:read"] },
        { audience: api, scopes: [] }
      ],
      id: `0x${"11".repeat(32)}`,
      epoch: 7,
      validAfter: 1_699_999_000,
      validUntil: 1_700_003_600,
      maxRequestValiditySeconds: 60,
      remainingDelegations: 0,
      delegateProfile: "erc8128"
    })
    expect(prepared.grant.audienceScopes).toEqual([
      { audience: api, scopes: [] },
      { audience: backup, scopes: ["a:read", "b:read"] }
    ])

    const canonical = rootGrant([
      { audience: api, scopes: ["resource:read", "resource:write"] },
      { audience: backup, scopes: ["resource:read"] }
    ])
    const reordered = rootGrant([
      { audience: backup, scopes: ["resource:read"] },
      { audience: api, scopes: ["resource:write", "resource:read"] }
    ])
    expect(() => validateDelegationStructure(reordered)).not.toThrow()
    // EIP-712 hashing follows the signed order.
    expect(hashDelegation(reordered)).not.toBe(hashDelegation(canonical))
    const link = unsigned(reordered)
    expect(decodeDelegationLink(encodeDelegationLink(link))).toEqual(link)
    // Authority comparisons ignore order.
    expect(() =>
      resolve(
        reordered,
        childGrant(reordered, [{ audience: api, scopes: ["resource:write"] }])
      )
    ).not.toThrow()
  })

  test("hashes the nested AudienceScope type like the Solidity verifier", () => {
    expect(DELEGATION_TYPES.AudienceScope).toEqual([
      { name: "audience", type: "string" },
      { name: "scopes", type: "string[]" }
    ])
    // DelegationVerifier.t.sol pins these values for the same grants.
    const grant = rootGrant([
      { audience: api, scopes: ["resource:read", "resource:write"] },
      { audience: backup, scopes: ["resource:read"] }
    ])
    const structHash = (value: Delegation) =>
      hashStruct({
        data: getDelegationTypedData(value).message,
        primaryType: "Delegation",
        types: DELEGATION_TYPES
      })
    expect(structHash(grant)).toBe(
      "0x529983268ec163a9437017cd804e3cba723dd7c57e612b1f44f9e7b4361283cd"
    )
    expect(hashDelegation(grant)).toBe(
      "0x06918bd1558aa49f9829121b7a9386d14b71f66fc7227c00e29c5418cf5eae34"
    )
    expect(
      structHash(
        rootGrant([
          { audience: api, scopes: ["resource:read", "resource:write"] },
          { audience: backup, scopes: [] }
        ])
      )
    ).toBe("0x3db0a1d57435745537de56bc08e34efd0682166e4cee6f34e3233e847fc262ab")
  })

  test("pins entry order and empty-value hash vectors shared with Solidity", () => {
    // ERC-8395 test-vectors.md; DelegationVerifier.t.sol pins the same values.
    const third = "https://third.example"
    const g0Entries = [
      { audience: api, scopes: ["resource:read", "resource:write"] },
      { audience: backup, scopes: ["resource:read"] }
    ]
    const vectors: [Delegation, string][] = [
      [
        rootGrant([...g0Entries, { audience: third, scopes: [] }]),
        "0x935aafae84d18d17004ccd475d2cc2c5739507cff4f39251a0fb818af2a63b20"
      ],
      [
        rootGrant([{ audience: third, scopes: [] }, ...g0Entries]),
        "0x02b233d67019685e26d05d3eaf3184ec9ec9bb10dd51e3dc0ff8dc06a2429a8f"
      ],
      [
        rootGrant([
          { audience: api, scopes: ["resource:write", "resource:read"] },
          { audience: backup, scopes: ["resource:read"] }
        ]),
        "0xe64c9d5a959a828e7e755a53d7c88e7b0642b058a4931d0e1d99c04b253e100e"
      ],
      [
        // Invalid as a grant; hashing alone encodes "" as keccak256("").
        {
          ...rootGrant([{ audience: "", scopes: [""] }]),
          requiredComponents: [""]
        },
        "0xdd228e3ae13d11ce2a9aa74a23bb5073a2afd236c7c6a751d28f43aae3f016f1"
      ],
      [
        { ...rootGrant(g0Entries), requiredComponents: [] },
        "0xbbe5ff4ae9aa964a98f15c830d02d8ef75913cc60ceb6f64680d76afc96d7491"
      ]
    ]
    for (const [grant, expected] of vectors) {
      expect(bytesToHex(hashDelegationStruct(grant))).toBe(
        expected as `0x${string}`
      )
      expect(
        hashStruct({
          data: getDelegationTypedData(grant).message,
          primaryType: "Delegation",
          types: DELEGATION_TYPES
        })
      ).toBe(expected as `0x${string}`)
    }
  })

  test("computes the same digests and signing input as viem's EIP-712", () => {
    const rootAccount: AccountIdentity = {
      chainId: 1,
      address: "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"
    }
    const cases: [Delegation, AccountIdentity | undefined][] = [
      [
        rootGrant([
          { audience: api, scopes: ["resource:read", "resource:write"] },
          { audience: backup, scopes: [] }
        ]),
        undefined
      ],
      [
        {
          ...rootGrant([
            { audience: "https://third.example", scopes: [] },
            { audience: api, scopes: ["z:z", "a:a", "m:m"] }
          ]),
          issuer: `eip155:8453:${root.address.toLowerCase()}`,
          epoch: Number.MAX_SAFE_INTEGER,
          validAfter: 0,
          validUntil: Number.MAX_SAFE_INTEGER,
          maxRequestValiditySeconds: 0xffff_ffff,
          remainingDelegations: 0,
          requiredComponents: ["@method", '@query-param;name="id"']
        },
        undefined
      ],
      [q2Grant, rootAccount]
    ]
    for (const [grant, revocationAccount] of cases) {
      const typedData = getDelegationTypedData(grant, revocationAccount)
      expect(hashDelegation(grant, revocationAccount)).toBe(
        hashTypedData(typedData)
      )
      const domain = hashDomain({
        domain: {
          ...typedData.domain,
          chainId: BigInt(typedData.domain.chainId)
        },
        types: {
          EIP712Domain: [
            { name: "name", type: "string" },
            { name: "version", type: "string" },
            { name: "chainId", type: "uint256" },
            { name: "verifyingContract", type: "address" }
          ]
        }
      })
      expect(
        bytesToHex(getDelegationProofMessage(grant, revocationAccount))
      ).toBe(
        concatHex([
          "0x1901",
          domain,
          hashStruct({
            data: typedData.message,
            primaryType: "Delegation",
            types: DELEGATION_TYPES
          })
        ])
      )
    }
  })

  test("attenuates per Audience", () => {
    const parent = rootGrant([
      { audience: api, scopes: ["resource:read", "resource:write"] },
      { audience: backup, scopes: ["resource:read"] }
    ])
    const resolved = resolve(
      parent,
      childGrant(parent, [
        { audience: api, scopes: ["resource:write"] },
        { audience: backup, scopes: [] }
      ])
    )
    expect(resolved.effectiveAudiences).toEqual([api, backup])
    expect(resolved.effectiveAudienceScopes).toEqual([
      { audience: api, scopes: ["resource:write"] },
      { audience: backup, scopes: [] }
    ])
    for (const broadened of [
      // An Audience the parent does not hold.
      [{ audience: "https://other.example", scopes: [] }],
      // A token the parent does not hold anywhere.
      [{ audience: api, scopes: ["resource:admin"] }],
      // A token the parent holds only at another Audience.
      [{ audience: backup, scopes: ["resource:write"] }]
    ]) {
      expect(() => resolve(parent, childGrant(parent, broadened))).toThrow(
        "broadens"
      )
    }
    // An Audience kept without tokens cannot regain them further down.
    const narrowed = childGrant(parent, [{ audience: backup, scopes: [] }])
    const grandchild: Delegation = {
      ...narrowed,
      issuer: narrowed.delegate,
      delegate: `eip155:1:0x${"55".repeat(20)}`,
      id: `0x${"33".repeat(32)}`,
      remainingDelegations: 0,
      audienceScopes: [{ audience: backup, scopes: ["resource:read"] }],
      parentGrantHash: hashDelegation(narrowed)
    }
    expect(() => resolve(parent, narrowed, grandchild)).toThrow("broadens")
  })

  test("checks the Audience and route scopes at the request origin", async () => {
    const link = await sign(
      rootGrant([
        { audience: api, scopes: ["resource:read"] },
        { audience: backup, scopes: ["resource:write"] }
      ]),
      root
    )
    const chain = { links: [link] }
    expect(
      await verify(await request(delegateA, chain, "at-api"))
    ).toMatchObject({ ok: true, delegated: true })
    expect(
      await verify(await request(delegateA, chain, "write-at-api"), [
        "resource:write"
      ])
    ).toEqual({ ok: false, reason: "insufficient_scope" })
    const atBackup = (nonce: string) =>
      request(delegateA, chain, nonce, `${backup}/resource`)
    expect(
      await verify(await atBackup("write-at-backup"), ["resource:write"])
    ).toMatchObject({ ok: true, delegated: true })
    expect(await verify(await atBackup("read-at-backup"))).toEqual({
      ok: false,
      reason: "insufficient_scope"
    })

    // An origin with no entry is outside the Effective Audience.
    const signed = await request(delegateA, chain, "elsewhere")
    expect(
      await verify(
        new Request("https://other.example/resource", {
          headers: signed.headers,
          method: signed.method
        })
      )
    ).toEqual({ ok: false, reason: "audience_mismatch" })
    await expect(
      request(delegateA, chain, "client-guard", "https://other.example/x")
    ).rejects.toMatchObject({ code: "INVALID_OPTIONS" })
  })

  test("an Audience without tokens authenticates but grants no scopes", async () => {
    const chain = {
      links: [await sign(rootGrant([{ audience: api, scopes: [] }]), root)]
    }
    expect(
      await verify(await request(delegateA, chain, "no-scopes"), [])
    ).toMatchObject({ ok: true, delegated: true })
    expect(await verify(await request(delegateA, chain, "needs-read"))).toEqual(
      { ok: false, reason: "insufficient_scope" }
    )
    // Granting no tokens needs no scope processing.
    expect(
      await verify(await request(delegateA, chain, "unprocessed"), [], false)
    ).toMatchObject({ ok: true, delegated: true })
    const granting = {
      links: [
        await sign(
          rootGrant([{ audience: api, scopes: ["resource:read"] }]),
          root
        )
      ]
    }
    expect(
      await verify(await request(delegateA, granting, "unsupported"), [], false)
    ).toEqual({ ok: false, reason: "unsupported_scopes" })
  })

  test("round-trips entries through the delegation field", async () => {
    const parent = await sign(
      rootGrant([
        { audience: api, scopes: ["resource:read", "resource:write"] },
        { audience: backup, scopes: [] }
      ]),
      root
    )
    const child = await sign(
      childGrant(parent.grant, [{ audience: api, scopes: ["resource:read"] }]),
      delegateA
    )
    const field = formatDelegationField({ links: [parent, child] })
    expect(parseDelegationField(field).chain).toEqual({
      links: [parent, child]
    })
  })

  test("requires a route authority Audience in the chain, comparing tokens at the request origin", async () => {
    const chain = {
      links: [
        await sign(
          rootGrant([
            { audience: api, scopes: ["resource:read"] },
            { audience: backup, scopes: ["resource:write"] }
          ]),
          root
        )
      ]
    }
    const route = (audience: string, scopes: string[]) => ({
      authority: { audience, scopes },
      requiredScopes: []
    })
    expect(
      await verifyWith(
        await request(delegateA, chain, "authority-outside"),
        route("https://other.example", [])
      )
    ).toEqual({ ok: false, reason: "audience_mismatch" })
    // The route names another Audience of the chain than the request origin.
    expect(
      await verifyWith(
        await request(delegateA, chain, "authority-read"),
        route(backup, ["resource:read"])
      )
    ).toMatchObject({ ok: true, delegated: true })
    expect(
      await verifyWith(
        await request(delegateA, chain, "authority-write"),
        route(backup, ["resource:write"])
      )
    ).toEqual({ ok: false, reason: "insufficient_scope" })
  })

  test("drops an Audience a child omits", async () => {
    const parent = rootGrant([
      { audience: api, scopes: ["resource:read"] },
      { audience: backup, scopes: ["resource:read"] }
    ])
    const chain = {
      links: [
        await sign(parent, root),
        await sign(
          childGrant(parent, [{ audience: api, scopes: ["resource:read"] }]),
          delegateA
        )
      ]
    }
    expect(
      await verify(await request(delegateB, chain, "kept-audience"))
    ).toMatchObject({ ok: true, delegated: true })
    expect(
      await verify(
        retarget(await request(delegateB, chain, "dropped-audience"), backup)
      )
    ).toEqual({ ok: false, reason: "audience_mismatch" })
  })

  test("attenuates per Audience through a JWK-issued child", async () => {
    const issuer = await p256Signer()
    const rootAccount = { address: root.address, chainId: 1 }
    const parent: Delegation = {
      ...rootGrant([
        { audience: api, scopes: ["resource:read", "resource:write"] },
        { audience: backup, scopes: ["resource:read"] }
      ]),
      delegate: issuer.delegate,
      delegateProfile: issuer.delegateProfile
    }
    const child: Delegation = {
      ...childGrant(parent, [
        { audience: api, scopes: ["resource:write"] },
        { audience: backup, scopes: [] }
      ]),
      issuer: getDelegateId(parent),
      epoch: parent.epoch
    }
    const chain = {
      links: [
        await sign(parent, root),
        {
          grant: child,
          signature: bytesToHex(
            await issuer.sign(getDelegationProofMessage(child, rootAccount))
          )
        }
      ]
    }
    const atApi = (nonce: string) => request(delegateB, chain, nonce)
    const atBackup = (nonce: string) =>
      request(delegateB, chain, nonce, `${backup}/resource`)
    expect(
      await verify(await atApi("jwk-api-write"), ["resource:write"])
    ).toMatchObject({ ok: true, delegated: true })
    // The child kept only resource:write at api.example.
    expect(await verify(await atApi("jwk-api-read"))).toEqual({
      ok: false,
      reason: "insufficient_scope"
    })
    expect(await verify(await atBackup("jwk-backup-none"), [])).toMatchObject({
      ok: true,
      delegated: true
    })
    expect(await verify(await atBackup("jwk-backup-read"))).toEqual({
      ok: false,
      reason: "insufficient_scope"
    })
  })

  test("refuses unprocessable scopes only for tokens at the request origin", async () => {
    const chain = {
      links: [
        await sign(
          rootGrant([
            { audience: api, scopes: [] },
            { audience: backup, scopes: ["resource:read"] }
          ]),
          root
        )
      ]
    }
    expect(
      await verify(
        await request(delegateA, chain, "tokens-elsewhere"),
        [],
        false
      )
    ).toMatchObject({ ok: true, delegated: true })
    expect(
      await verify(
        await request(delegateA, chain, "tokens-here", `${backup}/resource`),
        [],
        false
      )
    ).toEqual({ ok: false, reason: "unsupported_scopes" })
  })
})

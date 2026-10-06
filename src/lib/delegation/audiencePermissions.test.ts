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
  AudiencePermission,
  Delegation,
  DelegationChain,
  DelegationLink,
  RegisteredDelegateSigner,
  VerifyPolicy
} from "../../types"
import { verifyRequest } from "../../verify"
import { Erc8128Error } from "../Erc8128Error"
import { bytesToHex } from "../utilities"
import { getAudiencePermissions } from "./audiencePermissions"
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
  hashDelegationLink,
  hashDelegationStruct,
  parseDelegationField,
  validateDelegationStructure
} from "./delegationField"
import { q2Grant } from "./profileFixtures"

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

const rootGrant = (audiencePermissions: AudiencePermission[]): Delegation => ({
  issuer: `eip155:1:${root.address.toLowerCase()}`,
  delegate: `eip155:1:${delegateA.address.toLowerCase()}`,
  audiencePermissions,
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
})

const childGrant = (
  parent: Delegation,
  audiencePermissions: AudiencePermission[]
): Delegation => ({
  issuer: parent.delegate,
  delegate: `eip155:1:${delegateB.address.toLowerCase()}`,
  audiencePermissions,
  id: `0x${"22".repeat(32)}`,
  epoch: 3,
  validAfter: 1_699_999_500,
  validUntil: 1_700_001_800,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128-eoa",
  remainingDelegations: 1,
  requireNonReplayable: true,
  requiredComponents: [],
  parentGrantHash: hashDelegationLink({ grant: parent })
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
  signature: await issuer.signTypedData(
    getDelegationTypedData({ grant: grant })
  )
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
    requiredPermissions = ["resource:read"],
    permissionsSupported,
    ...policy
  }: Omit<VerifyPolicy, "delegation"> & {
    requiredPermissions?: readonly string[]
    permissionsSupported?: boolean
  } = {}
) =>
  verifyRequest({
    request: signed,
    nonceStore: new BoundedMemoryNonceStore(),
    policy: {
      now: () => 1_700_000_001,
      clockSkewSec: 30,
      principal: "delegated",
      ...policy,
      delegation: {
        requiredPermissions,
        ...(permissionsSupported === undefined ? {} : { permissionsSupported }),
        verifyStatuses: (contexts) => contexts.map(() => "valid" as const)
      }
    },
    verifyDigest: async ({ address, digest, signature }) =>
      (await recoverAddress({ hash: digest, signature })).toLowerCase() ===
      address.toLowerCase(),
    verifyMessage: () => false
  })

const verify = (
  signed: Request,
  requiredPermissions: readonly string[] = ["resource:read"],
  permissionsSupported?: boolean
) => verifyWith(signed, { requiredPermissions, permissionsSupported })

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

describe("per-Audience permissions", () => {
  test("reads the tokens of one Audience's entry", () => {
    const audiencePermissions = [
      { audience: api, permissions: ["orders:read", "orders:write"] },
      { audience: backup, permissions: [] }
    ]
    expect(getAudiencePermissions(audiencePermissions, api)).toEqual([
      "orders:read",
      "orders:write"
    ])
    expect(getAudiencePermissions(audiencePermissions, backup)).toEqual([])
    expect(
      getAudiencePermissions(audiencePermissions, "https://other.example")
    ).toBe(null)
    // A copy: callers may sort or extend it without touching the grant.
    getAudiencePermissions(audiencePermissions, api)?.push("orders:admin")
    expect(audiencePermissions[0]?.permissions).toEqual([
      "orders:read",
      "orders:write"
    ])
  })

  test("requires non-empty entries with distinct canonical Audiences and Token permissions", () => {
    const valid = rootGrant([
      { audience: api, permissions: ["resource:read"] },
      { audience: backup, permissions: [] }
    ])
    expect(() => validateDelegationStructure(valid)).not.toThrow()
    const invalid: [AudiencePermission[], string][] = [
      [[], "PARSE_ERROR"],
      [
        [
          { audience: api, permissions: ["resource:read"] },
          { audience: api, permissions: ["resource:write"] }
        ],
        "PARSE_ERROR"
      ],
      [[{ audience: api, permissions: ["not a token"] }], "PARSE_ERROR"],
      [[{ audience: api, permissions: ["9lives"] }], "PARSE_ERROR"],
      [[{ audience: api, permissions: [""] }], "PARSE_ERROR"],
      [[{ audience: `${api}/`, permissions: [] }], "INVALID_OPTIONS"],
      [
        [{ audience: "http://api.example", permissions: [] }],
        "INVALID_OPTIONS"
      ],
      [
        [{ audience: "https://API.example", permissions: [] }],
        "INVALID_OPTIONS"
      ],
      [
        Array.from({ length: 33 }, (_, index) => ({
          audience: `https://host${index}.example`,
          permissions: []
        })),
        "DELEGATION_TOO_LARGE"
      ],
      [
        Array.from({ length: 2 }, (_, host) => ({
          audience: `https://host${host}.example`,
          permissions: Array.from({ length: 65 }, (_, i) => `scope${i}:read`)
        })),
        "DELEGATION_TOO_LARGE"
      ]
    ]
    for (const [audiencePermissions, code] of invalid) {
      expect(
        errorCode(() =>
          validateDelegationStructure(rootGrant(audiencePermissions))
        )
      ).toBe(code)
    }
    expect(
      errorCode(() =>
        validateDelegationStructure(
          rootGrant([
            {
              audience: api,
              permissions: ["resource:read"],
              extra: true
            } as AudiencePermission
          ])
        )
      )
    ).toBe("PARSE_ERROR")
    // On the wire, a repeated Audience fails parsing, before cryptography.
    const duplicate = rootGrant([
      { audience: api, permissions: [] },
      { audience: api, permissions: [] }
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
      audiencePermissions: [
        { audience: backup, permissions: ["b:read", "a:read", "b:read"] },
        { audience: api, permissions: [] }
      ],
      id: `0x${"11".repeat(32)}`,
      epoch: 7,
      validAfter: 1_699_999_000,
      validUntil: 1_700_003_600,
      maxRequestValiditySeconds: 60,
      remainingDelegations: 0,
      delegateProfile: "erc8128-eoa",
      requireNonReplayable: true
    })
    expect(prepared.grant.audiencePermissions).toEqual([
      { audience: api, permissions: [] },
      { audience: backup, permissions: ["a:read", "b:read"] }
    ])

    const canonical = rootGrant([
      { audience: api, permissions: ["resource:read", "resource:write"] },
      { audience: backup, permissions: ["resource:read"] }
    ])
    const reordered = rootGrant([
      { audience: backup, permissions: ["resource:read"] },
      { audience: api, permissions: ["resource:write", "resource:read"] }
    ])
    expect(() => validateDelegationStructure(reordered)).not.toThrow()
    // EIP-712 hashing follows the signed order.
    expect(hashDelegationLink({ grant: reordered })).not.toBe(
      hashDelegationLink({ grant: canonical })
    )
    const link = unsigned(reordered)
    expect(decodeDelegationLink(encodeDelegationLink(link))).toEqual(link)
    // Authority comparisons ignore order.
    expect(() =>
      resolve(
        reordered,
        childGrant(reordered, [
          { audience: api, permissions: ["resource:write"] }
        ])
      )
    ).not.toThrow()
  })

  test("hashes the nested AudiencePermission type like the Solidity verifier", () => {
    expect(DELEGATION_TYPES.AudiencePermission).toEqual([
      { name: "audience", type: "string" },
      { name: "permissions", type: "string[]" }
    ])
    // DelegationVerifier.t.sol pins these values for the same grants.
    const grant = rootGrant([
      { audience: api, permissions: ["resource:read", "resource:write"] },
      { audience: backup, permissions: ["resource:read"] }
    ])
    const structHash = (value: Delegation) =>
      hashStruct({
        data: getDelegationTypedData({ grant: value }).message,
        primaryType: "Delegation",
        types: DELEGATION_TYPES
      })
    expect(structHash(grant)).toBe(
      "0xf0d6cbe894222e9e0eca4a7a3ad0ba3dbe6bdf6ee96adb4d9f2bbbf7c69512fd"
    )
    expect(hashDelegationLink({ grant: grant })).toBe(
      "0xc0f5891552ee5ec8c223728ecfeccc709640745a5c949c9d3882db63adb12a08"
    )
    expect(
      structHash(
        rootGrant([
          { audience: api, permissions: ["resource:read", "resource:write"] },
          { audience: backup, permissions: [] }
        ])
      )
    ).toBe("0x408df08af0f23c454f4e97922778ddbf69a66aea1942de83c77747192280b195")
  })

  test("pins entry order and empty-value hash vectors shared with Solidity", () => {
    // ERC-8395 test-vectors.md; DelegationVerifier.t.sol pins the same values.
    const third = "https://third.example"
    const g0Entries = [
      { audience: api, permissions: ["resource:read", "resource:write"] },
      { audience: backup, permissions: ["resource:read"] }
    ]
    const vectors: [Delegation, string][] = [
      [
        rootGrant([...g0Entries, { audience: third, permissions: [] }]),
        "0x664fc8f999bbfcc92afaf96d87544357e5998cf8008898705902c6a60d6c9c79"
      ],
      [
        rootGrant([{ audience: third, permissions: [] }, ...g0Entries]),
        "0xb5ff47125c34766915b13fbc64a53bee13f793804113aeb0914c5e73914c95a9"
      ],
      [
        rootGrant([
          { audience: api, permissions: ["resource:write", "resource:read"] },
          { audience: backup, permissions: ["resource:read"] }
        ]),
        "0x8783f3521663d493eaf15c33f442f95863b604a2c33db083237b73608953937d"
      ],
      [
        // Invalid as a grant; hashing alone encodes "" as keccak256("").
        {
          ...rootGrant([{ audience: "", permissions: [""] }]),
          requiredComponents: [""]
        },
        "0xcf468d988194435eb9661b71a8fe50346ef80958d2e21d84a77785be8d7974a9"
      ],
      [
        { ...rootGrant(g0Entries), requiredComponents: [] },
        "0x62153881ad68a203c302db25a16f54df664f2b970b10ac374fcc53f482a5ceb5"
      ]
    ]
    for (const [grant, expected] of vectors) {
      expect(bytesToHex(hashDelegationStruct(grant))).toBe(
        expected as `0x${string}`
      )
      expect(
        hashStruct({
          data: getDelegationTypedData({ grant: grant }).message,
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
          { audience: api, permissions: ["resource:read", "resource:write"] },
          { audience: backup, permissions: [] }
        ]),
        undefined
      ],
      [
        {
          ...rootGrant([
            { audience: "https://third.example", permissions: [] },
            { audience: api, permissions: ["z:z", "a:a", "m:m"] }
          ]),
          issuer: `eip155:8453:${root.address.toLowerCase()}`,
          epoch: Number.MAX_SAFE_INTEGER,
          validAfter: 0,
          validUntil: Number.MAX_SAFE_INTEGER,
          maxRequestValiditySeconds: 0xffff_ffff,
          remainingDelegations: 0,
          requireNonReplayable: false,
          requiredComponents: ["@method", '@query-param;name="id"']
        },
        undefined
      ],
      [q2Grant, rootAccount]
    ]
    for (const [grant, revocationAccount] of cases) {
      const typedData = getDelegationTypedData(
        { grant: grant },
        revocationAccount
      )
      expect(hashDelegationLink({ grant: grant }, revocationAccount)).toBe(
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
        bytesToHex(
          getDelegationProofMessage({ grant: grant }, revocationAccount)
        )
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
      { audience: api, permissions: ["resource:read", "resource:write"] },
      { audience: backup, permissions: ["resource:read"] }
    ])
    const resolved = resolve(
      parent,
      childGrant(parent, [
        { audience: api, permissions: ["resource:write"] },
        { audience: backup, permissions: [] }
      ])
    )
    expect(resolved.effectiveAudiences).toEqual([api, backup])
    expect(resolved.effectiveAudiencePermissions).toEqual([
      { audience: api, permissions: ["resource:write"] },
      { audience: backup, permissions: [] }
    ])
    for (const broadened of [
      // An Audience the parent does not hold.
      [{ audience: "https://other.example", permissions: [] }],
      // A token the parent does not hold anywhere.
      [{ audience: api, permissions: ["resource:admin"] }],
      // A token the parent holds only at another Audience.
      [{ audience: backup, permissions: ["resource:write"] }]
    ]) {
      expect(() => resolve(parent, childGrant(parent, broadened))).toThrow(
        "broadens"
      )
    }
    // An Audience kept without tokens cannot regain them further down.
    const narrowed = childGrant(parent, [{ audience: backup, permissions: [] }])
    const grandchild: Delegation = {
      ...narrowed,
      issuer: narrowed.delegate,
      delegate: `eip155:1:0x${"55".repeat(20)}`,
      id: `0x${"33".repeat(32)}`,
      remainingDelegations: 0,
      audiencePermissions: [
        { audience: backup, permissions: ["resource:read"] }
      ],
      parentGrantHash: hashDelegationLink({ grant: narrowed })
    }
    expect(() => resolve(parent, narrowed, grandchild)).toThrow("broadens")
  })

  test("checks the Audience and route permissions at the request origin", async () => {
    const link = await sign(
      rootGrant([
        { audience: api, permissions: ["resource:read"] },
        { audience: backup, permissions: ["resource:write"] }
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
    ).toEqual({ ok: false, reason: "insufficient_permissions" })
    const atBackup = (nonce: string) =>
      request(delegateA, chain, nonce, `${backup}/resource`)
    expect(
      await verify(await atBackup("write-at-backup"), ["resource:write"])
    ).toMatchObject({ ok: true, delegated: true })
    expect(await verify(await atBackup("read-at-backup"))).toEqual({
      ok: false,
      reason: "insufficient_permissions"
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

  test("an Audience without tokens authenticates but grants no permissions", async () => {
    const chain = {
      links: [await sign(rootGrant([{ audience: api, permissions: [] }]), root)]
    }
    expect(
      await verify(await request(delegateA, chain, "no-permissions"), [])
    ).toMatchObject({ ok: true, delegated: true })
    expect(await verify(await request(delegateA, chain, "needs-read"))).toEqual(
      { ok: false, reason: "insufficient_permissions" }
    )
    // Granting no tokens needs no permission processing.
    expect(
      await verify(await request(delegateA, chain, "unprocessed"), [], false)
    ).toMatchObject({ ok: true, delegated: true })
    const granting = {
      links: [
        await sign(
          rootGrant([{ audience: api, permissions: ["resource:read"] }]),
          root
        )
      ]
    }
    expect(
      await verify(await request(delegateA, granting, "unsupported"), [], false)
    ).toEqual({ ok: false, reason: "unsupported_permissions" })
  })

  test("round-trips entries through the delegation field", async () => {
    const parent = await sign(
      rootGrant([
        { audience: api, permissions: ["resource:read", "resource:write"] },
        { audience: backup, permissions: [] }
      ]),
      root
    )
    const child = await sign(
      childGrant(parent.grant, [
        { audience: api, permissions: ["resource:read"] }
      ]),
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
            { audience: api, permissions: ["resource:read"] },
            { audience: backup, permissions: ["resource:write"] }
          ]),
          root
        )
      ]
    }
    const route = (audience: string, permissions: string[]) => ({
      authority: { audience, permissions },
      requiredPermissions: []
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
    ).toEqual({ ok: false, reason: "insufficient_permissions" })
  })

  test("drops an Audience a child omits", async () => {
    const parent = rootGrant([
      { audience: api, permissions: ["resource:read"] },
      { audience: backup, permissions: ["resource:read"] }
    ])
    const chain = {
      links: [
        await sign(parent, root),
        await sign(
          childGrant(parent, [
            { audience: api, permissions: ["resource:read"] }
          ]),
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
        { audience: api, permissions: ["resource:read", "resource:write"] },
        { audience: backup, permissions: ["resource:read"] }
      ]),
      delegate: issuer.delegate,
      delegateProfile: issuer.delegateProfile
    }
    const child: Delegation = {
      ...childGrant(parent, [
        { audience: api, permissions: ["resource:write"] },
        { audience: backup, permissions: [] }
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
            await issuer.sign(
              getDelegationProofMessage({ grant: child }, rootAccount)
            )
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
      reason: "insufficient_permissions"
    })
    expect(await verify(await atBackup("jwk-backup-none"), [])).toMatchObject({
      ok: true,
      delegated: true
    })
    expect(await verify(await atBackup("jwk-backup-read"))).toEqual({
      ok: false,
      reason: "insufficient_permissions"
    })
  })

  test("refuses unprocessable permissions only for tokens at the request origin", async () => {
    const chain = {
      links: [
        await sign(
          rootGrant([
            { audience: api, permissions: [] },
            { audience: backup, permissions: ["resource:read"] }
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
    ).toEqual({ ok: false, reason: "unsupported_permissions" })
  })
})

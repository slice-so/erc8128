import { describe, expect, test } from "bun:test"
import type { Delegation, DelegationLink, Hex } from "../../types"
import { bytesToHex } from "../utilities"
import {
  resolveDelegationField,
  resolveReceivedDelegationField
} from "./delegationChain"
import { formatDelegationField, hashDelegation } from "./delegationField"

const now = 1_700_000_000
const rootId = `eip155:1:0x${"31".repeat(20)}`
const delegateId = `eip155:1:0x${"32".repeat(20)}`
const leafId = `eip155:1:0x${"33".repeat(20)}`
const httpsPolicy = {}

// Decoding checks a field's structure, never its proofs.
const grant = (overrides: Partial<Delegation> = {}): Delegation => ({
  issuer: rootId,
  delegate: delegateId,
  audienceScopes: [{ audience: "https://api.example", scopes: ["read"] }],
  id: `0x${"41".repeat(32)}`,
  epoch: 7,
  validAfter: now - 100,
  validUntil: now + 600,
  maxRequestValiditySeconds: 60,
  delegateProfile: "erc8128",
  remainingDelegations: 2,
  requiredComponents: [],
  parentGrantHash: `0x${"00".repeat(32)}`,
  ...overrides
})

const field = (
  links: Delegation[],
  signature: Hex = `0x${"aa".repeat(65)}`
): string =>
  formatDelegationField({
    links: links.map(
      (linkGrant): DelegationLink => ({
        grant: linkGrant,
        signature
      })
    )
  })

const idOf = (index: number): Hex =>
  bytesToHex(Uint8Array.from({ length: 32 }, (_, byte) => (index >> byte) & 1))

describe("resolveReceivedDelegationField", () => {
  test("decodes a header value once and answers its frozen resolution after", () => {
    const value = field([grant({ id: idOf(1_000) })])
    const first = resolveReceivedDelegationField(value, httpsPolicy, 4)
    expect(resolveReceivedDelegationField(value, httpsPolicy, 4)).toBe(first)
    expect(first).toEqual(resolveDelegationField(value, httpsPolicy, 4))
    expect(Object.isFrozen(first)).toBe(true)
    expect(Object.isFrozen(first.chain.chain.links[0]?.grant)).toBe(true)
    expect(
      Object.isFrozen(first.chain.effectiveAudienceScopes[0]?.scopes)
    ).toBe(true)
    expect(() => {
      first.chain.effectiveAudiences.push("https://other.example")
    }).toThrow()
  })

  test("keeps a resolution to the policy and depth it was decoded under", () => {
    const loopback = field([
      grant({
        id: idOf(1_001),
        audienceScopes: [{ audience: "http://localhost:3000", scopes: [] }]
      })
    ])
    expect(
      resolveReceivedDelegationField(
        loopback,
        { allowLoopbackAudiences: true },
        4
      ).chain.effectiveAudiences
    ).toEqual(["http://localhost:3000"])
    expect(() =>
      resolveReceivedDelegationField(loopback, httpsPolicy, 4)
    ).toThrow("HTTP loopback Audience requires explicit local-development")

    const root = grant({ id: idOf(1_002) })
    const twoLinks = field([
      root,
      grant({
        issuer: delegateId,
        delegate: leafId,
        id: idOf(1_003),
        remainingDelegations: 1,
        parentGrantHash: hashDelegation(root)
      })
    ])
    expect(
      resolveReceivedDelegationField(twoLinks, httpsPolicy, 4).delegateIds
    ).toEqual([delegateId, leafId])
    expect(() =>
      resolveReceivedDelegationField(twoLinks, httpsPolicy, 1)
    ).toThrow("Delegation Chain exceeds")
  })

  test("keeps the 256 fields used last", () => {
    const first = field([grant({ id: idOf(0) })])
    const resolved = resolveReceivedDelegationField(first, httpsPolicy, 4)
    for (let index = 1; index <= 255; index += 1) {
      resolveReceivedDelegationField(
        field([grant({ id: idOf(index) })]),
        httpsPolicy,
        4
      )
    }
    // Used again, the first field is the newest: the next evicts another.
    expect(resolveReceivedDelegationField(first, httpsPolicy, 4)).toBe(resolved)
    resolveReceivedDelegationField(
      field([grant({ id: idOf(256) })]),
      httpsPolicy,
      4
    )
    expect(resolveReceivedDelegationField(first, httpsPolicy, 4)).toBe(resolved)
    for (let index = 257; index <= 512; index += 1) {
      resolveReceivedDelegationField(
        field([grant({ id: idOf(index) })]),
        httpsPolicy,
        4
      )
    }
    const decodedAgain = resolveReceivedDelegationField(first, httpsPolicy, 4)
    expect(decodedAgain).not.toBe(resolved)
    expect(decodedAgain).toEqual(resolved)
  })

  test("keeps at most 4 MiB of header values", () => {
    // 25 links whose proofs fill a Byte Sequence: a field of about 2.1 MiB.
    const large = (index: number) => {
      const links: Delegation[] = []
      for (let depth = 0; depth < 25; depth += 1) {
        const parent = links.at(-1)
        links.push(
          grant({
            issuer:
              parent === undefined
                ? rootId
                : `eip155:1:0x${(depth + 100).toString(16).padStart(40, "0")}`,
            delegate: `eip155:1:0x${(depth + 101).toString(16).padStart(40, "0")}`,
            id: idOf(2_000 + index * 100 + depth),
            remainingDelegations: 30 - depth,
            parentGrantHash:
              parent === undefined
                ? `0x${"00".repeat(32)}`
                : hashDelegation(parent)
          })
        )
      }
      return field(links, `0x${"bb".repeat(65_000)}`)
    }
    const first = large(0)
    expect(first.length).toBeGreaterThan(2 * 1024 * 1024)
    const resolved = resolveReceivedDelegationField(first, httpsPolicy, 32)
    expect(resolveReceivedDelegationField(first, httpsPolicy, 32)).toBe(
      resolved
    )
    resolveReceivedDelegationField(large(1), httpsPolicy, 32)
    expect(resolveReceivedDelegationField(first, httpsPolicy, 32)).not.toBe(
      resolved
    )
  })
})

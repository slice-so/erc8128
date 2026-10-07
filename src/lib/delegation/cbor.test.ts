import { describe, expect, test } from "bun:test"
import type { DelegationLink } from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { bytesToHex, hexToBytes } from "../utilities"
import { completeDelegationGrant } from "./createDelegationGrant"
import {
  decodeDelegationLink,
  encodeDelegationLink,
  getDelegationTypedData,
  hashDelegation
} from "./delegationField"

const link: DelegationLink = {
  grant: {
    issuer: `eip155:1:0x${"11".repeat(20)}`,
    delegate: `eip155:1:0x${"22".repeat(20)}`,
    audiencePermissions: [{ audience: "https://api.example", permissions: [] }],
    id: `0x${"33".repeat(32)}`,
    epoch: 7,
    validAfter: 10,
    validUntil: 20,
    maxRequestValiditySeconds: 1,
    delegateProfile: "erc8128-eoa",
    remainingDelegations: 2,
    requireNonReplayable: true,
    requiredComponents: [],
    parentGrantHash: `0x${"00".repeat(32)}`
  },
  signature: "0x01"
}

const concatenate = (...parts: readonly Uint8Array[]): Uint8Array => {
  const output = new Uint8Array(
    parts.reduce((length, part) => length + part.length, 0)
  )
  let offset = 0
  for (const part of parts) {
    output.set(part, offset)
    offset += part.length
  }
  return output
}

const findBytes = (bytes: Uint8Array, needle: Uint8Array): number => {
  for (let offset = 0; offset <= bytes.length - needle.length; offset += 1) {
    if (needle.every((value, index) => bytes[offset + index] === value)) {
      return offset
    }
  }
  throw new Error("Expected CBOR subsequence was not found.")
}

const replaceBytes = (
  bytes: Uint8Array,
  offset: number,
  removed: number,
  replacement: Uint8Array
): Uint8Array =>
  concatenate(
    bytes.slice(0, offset),
    replacement,
    bytes.slice(offset + removed)
  )

const audience = new TextEncoder().encode("https://api.example")
// The only entry: [audience, []], directly after `delegate`.
const entryOffset = (encoded: Uint8Array) =>
  findBytes(encoded, concatenate(Uint8Array.of(0x81, 0x82, 0x73), audience))

const expectErrorCode = (
  operation: () => void,
  expected: "DELEGATION_TOO_LARGE" | "PARSE_ERROR"
) => {
  let code: Erc8128Error["code"] | undefined
  try {
    operation()
  } catch (error) {
    if (error instanceof Erc8128Error) code = error.code
  }
  expect(code).toBe(expected)
}

describe("deterministic Delegation Link CBOR", () => {
  test("encodes each Audience entry as the two-element array [audience, tokens]", () => {
    const encoded = encodeDelegationLink(link)
    expect(encoded[0]).toBe(0x8d)
    const offset = entryOffset(encoded)
    expect(
      bytesToHex(encoded.slice(offset, offset + 3 + audience.length + 1))
    ).toBe(
      bytesToHex(
        concatenate(
          Uint8Array.of(0x81, 0x82, 0x73),
          audience,
          Uint8Array.of(0x80)
        )
      )
    )
    const entries = [
      { audience: "https://api.example", permissions: ["orders:read"] },
      { audience: "https://backup.example", permissions: [] }
    ]
    const candidate = {
      ...link,
      grant: { ...link.grant, audiencePermissions: entries }
    }
    expect(
      decodeDelegationLink(encodeDelegationLink(candidate)).grant
        .audiencePermissions
    ).toEqual(entries)
  })

  test("round-trips 128 tokens across 32 Audience entries while retaining array and byte bounds", () => {
    const entries = Array.from({ length: 32 }, (_, host) => ({
      audience: `https://host${host}.example`,
      permissions: Array.from(
        { length: 4 },
        (_, token) => `resource${token}:read`
      )
    }))
    const large = {
      ...link,
      grant: { ...link.grant, audiencePermissions: entries }
    }
    expect(
      decodeDelegationLink(encodeDelegationLink(large)).grant
        .audiencePermissions
    ).toEqual(entries)
    expectErrorCode(
      () =>
        encodeDelegationLink({
          ...large,
          grant: {
            ...large.grant,
            audiencePermissions: entries.map((entry, index) =>
              index === 31
                ? {
                    ...entry,
                    permissions: [...entry.permissions, "extra:read"]
                  }
                : entry
            )
          }
        }),
      "DELEGATION_TOO_LARGE"
    )
    expectErrorCode(
      () =>
        encodeDelegationLink({
          ...link,
          grant: {
            ...link.grant,
            audiencePermissions: Array.from({ length: 33 }, (_, host) => ({
              audience: `https://host${host}.example`,
              permissions: []
            }))
          }
        }),
      "DELEGATION_TOO_LARGE"
    )
    expectErrorCode(
      () =>
        encodeDelegationLink({
          ...link,
          grant: {
            ...link.grant,
            audiencePermissions: [
              {
                audience: "https://api.example",
                permissions: Array.from(
                  { length: 128 },
                  (_, i) => `resource${i}:${"a".repeat(200)}`
                )
              }
            ]
          }
        }),
      "DELEGATION_TOO_LARGE"
    )
    const encoded = encodeDelegationLink(link)
    const tokensOffset = entryOffset(encoded) + 3 + audience.length
    expectErrorCode(
      () =>
        decodeDelegationLink(
          replaceBytes(encoded, tokensOffset, 1, Uint8Array.of(0x98, 129))
        ),
      "DELEGATION_TOO_LARGE"
    )
  })

  test("rejects entries that are not exactly [audience, tokens] or nest deeper", () => {
    const encoded = encodeDelegationLink(link)
    const offset = entryOffset(encoded)
    const tokensOffset = offset + 3 + audience.length
    for (const malformed of [
      // Entry with three elements, or with only an audience.
      replaceBytes(encoded, offset + 1, 1, Uint8Array.of(0x83)),
      replaceBytes(encoded, offset + 1, 1, Uint8Array.of(0x81)),
      // Entry encoded as a map, and a bare audience string as the entry.
      replaceBytes(encoded, offset + 1, 1, Uint8Array.of(0xa2)),
      replaceBytes(encoded, offset + 1, 1, Uint8Array.of())
    ]) {
      expectErrorCode(() => decodeDelegationLink(malformed), "PARSE_ERROR")
    }
    // A token that is itself an array exceeds the permitted depth.
    expectErrorCode(
      () =>
        decodeDelegationLink(
          replaceBytes(encoded, tokensOffset, 1, Uint8Array.of(0x81, 0x80))
        ),
      "PARSE_ERROR"
    )
    // An empty `audiencePermissions` array is decodable but structurally invalid.
    expectErrorCode(
      () =>
        decodeDelegationLink(
          replaceBytes(
            encoded,
            offset,
            4 + audience.length,
            Uint8Array.of(0x80)
          )
        ),
      "PARSE_ERROR"
    )
  })
  test("rejects the previous ABI framing without a fallback", () => {
    expectErrorCode(
      () => decodeDelegationLink(Uint8Array.of(0x00, 0x00, 0x00, 0x40)),
      "PARSE_ERROR"
    )
  })

  test("uses shortest integer heads at every supported breakpoint", () => {
    const cases = [
      [23, "0x17"],
      [24, "0x1818"],
      [255, "0x18ff"],
      [256, "0x190100"],
      [65_535, "0x19ffff"],
      [65_536, "0x1a00010000"],
      [Number.MAX_SAFE_INTEGER, "0x1b001fffffffffffff"]
    ] as const
    for (const [epoch, expected] of cases) {
      const candidate = {
        ...link,
        grant: { ...link.grant, epoch }
      }
      const encoded = encodeDelegationLink(candidate)
      const id = concatenate(
        Uint8Array.of(0x58, 0x20),
        hexToBytes(link.grant.id)
      )
      const epochOffset = findBytes(encoded, id) + id.length
      const expectedBytes = hexToBytes(expected)
      expect(
        bytesToHex(
          encoded.slice(epochOffset, epochOffset + expectedBytes.length)
        )
      ).toBe(expected)
      expect(decodeDelegationLink(encoded)).toEqual(candidate)
    }
  })

  test("has an exact encoded length for a representative large proof", () => {
    const signature = Uint8Array.from(
      { length: 1_400 },
      (_, index) => index % 251
    )
    const encoded = encodeDelegationLink({
      ...link,
      signature: bytesToHex(signature)
    })
    expect(encoded).toHaveLength(1_586)
    expect(decodeDelegationLink(encoded).signature).toBe(bytesToHex(signature))
  })

  test("rejects non-deterministic, unsupported, and truncated CBOR", () => {
    const encoded = encodeDelegationLink(link)
    const id = concatenate(Uint8Array.of(0x58, 0x20), hexToBytes(link.grant.id))
    const epochOffset = findBytes(encoded, id) + id.length
    const booleanOffset = findBytes(encoded, Uint8Array.of(0xf5, 0x80, 0x41))
    const scalarOffset = findBytes(
      encoded,
      Uint8Array.of(0x07, 0x0a, 0x14, 0x01, 0x02)
    )
    const cases = [
      replaceBytes(encoded, 1, 2, Uint8Array.of(0x79, 0x00, 0x33)),
      replaceBytes(encoded, epochOffset, 1, Uint8Array.of(0x18, 0x07)),
      replaceBytes(encoded, epochOffset, 1, hexToBytes("0x1b0020000000000000")),
      replaceBytes(
        encoded,
        scalarOffset + 3,
        1,
        hexToBytes("0x1b0000000100000000")
      ),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0x9f)),
      replaceBytes(encoded, 1, 1, Uint8Array.of(0x7f)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0xae)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0xc0)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0xf9, 0x00, 0x00)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0x20)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0xf6)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0x8c)),
      replaceBytes(encoded, 0, 1, Uint8Array.of(0x8e)),
      replaceBytes(encoded, booleanOffset, 1, Uint8Array.of(0xf6)),
      replaceBytes(encoded, encoded.length - 2, 2, Uint8Array.of(0x5f)),
      concatenate(encoded, Uint8Array.of(0x00)),
      Uint8Array.of(0x9b),
      Uint8Array.of(0x8d, 0x78, 0x33)
    ]
    for (const malformed of cases) {
      expectErrorCode(() => decodeDelegationLink(malformed), "PARSE_ERROR")
    }
    for (const reserved of [0x9c, 0x9d, 0x9e]) {
      expectErrorCode(
        () => decodeDelegationLink(Uint8Array.of(reserved)),
        "PARSE_ERROR"
      )
    }
  })

  test("rejects malformed UTF-8 and malformed fixed-width byte strings", () => {
    const encoded = encodeDelegationLink(link)
    const malformedUtf8 = encoded.slice()
    malformedUtf8[3] = 0xff
    expectErrorCode(() => decodeDelegationLink(malformedUtf8), "PARSE_ERROR")

    const idHead = findBytes(
      encoded,
      concatenate(Uint8Array.of(0x58, 0x20), hexToBytes(link.grant.id))
    )
    expectErrorCode(
      () =>
        decodeDelegationLink(
          replaceBytes(encoded, idHead, 2, Uint8Array.of(0x58, 0x1f))
        ),
      "PARSE_ERROR"
    )
    expectErrorCode(
      () =>
        decodeDelegationLink(
          replaceBytes(encoded, encoded.length - 2, 2, Uint8Array.of(0x40))
        ),
      "PARSE_ERROR"
    )
  })

  test("rejects a permission with a leading Unicode byte-order mark", () => {
    const candidate = {
      ...link,
      grant: {
        ...link.grant,
        audiencePermissions: [
          {
            audience: "https://api.example",
            permissions: ["\ufeffresource:read"]
          }
        ]
      }
    }
    expectErrorCode(() => encodeDelegationLink(candidate), "PARSE_ERROR")
  })

  test("enforces string, array, link, and issuance limits", () => {
    const oversizedString = concatenate(
      Uint8Array.of(0x8d, 0x79, 0x01, 0x01),
      new Uint8Array(257).fill(0x61)
    )
    expectErrorCode(
      () => decodeDelegationLink(oversizedString),
      "DELEGATION_TOO_LARGE"
    )

    const encoded = encodeDelegationLink(link)
    const issuerLength = new TextEncoder().encode(link.grant.issuer).length
    const delegateLength = new TextEncoder().encode(link.grant.delegate).length
    const entriesOffset = 1 + 2 + issuerLength + 2 + delegateLength
    expect(entriesOffset).toBe(entryOffset(encoded))
    expectErrorCode(
      () =>
        decodeDelegationLink(
          replaceBytes(encoded, entriesOffset, 1, Uint8Array.of(0x98, 0x21))
        ),
      "DELEGATION_TOO_LARGE"
    )

    const oversizedSignature = new Uint8Array(8_192).fill(1)
    expectErrorCode(
      () =>
        encodeDelegationLink({
          ...link,
          signature: bytesToHex(oversizedSignature)
        }),
      "DELEGATION_TOO_LARGE"
    )
    expectErrorCode(
      () =>
        completeDelegationGrant(
          {
            grant: link.grant,
            digest: hashDelegation(link.grant),
            typedData: getDelegationTypedData(link.grant)
          },
          oversizedSignature
        ),
      "DELEGATION_TOO_LARGE"
    )
    expectErrorCode(
      () => decodeDelegationLink(new Uint8Array(8_193)),
      "DELEGATION_TOO_LARGE"
    )
  })

  test("rejects unpaired UTF-16 surrogates before encoding", () => {
    expectErrorCode(
      () =>
        encodeDelegationLink({
          ...link,
          grant: {
            ...link.grant,
            audiencePermissions: [
              { audience: "https://api.example", permissions: ["\ud800"] }
            ]
          }
        }),
      "PARSE_ERROR"
    )
  })
})

import { describe, expect, test } from "bun:test"
import { Erc8128Error } from "./Erc8128Error"
import {
  formatKeyId,
  formatReplayKey,
  isJwkThumbprintId,
  parseKeyId
} from "./keyId"

describe("formatKeyId", () => {
  test("formats a valid keyid", () => {
    expect(formatKeyId(1, "0x0000000000000000000000000000000000000001")).toBe(
      "eip155:1:0x0000000000000000000000000000000000000001"
    )
  })

  test("lowercases the address", () => {
    expect(formatKeyId(1, "0xAbCdEf0000000000000000000000000000000001")).toBe(
      "eip155:1:0xabcdef0000000000000000000000000000000001"
    )
  })

  test("supports large chain IDs", () => {
    expect(formatKeyId(137, "0x0000000000000000000000000000000000000001")).toBe(
      "eip155:137:0x0000000000000000000000000000000000000001"
    )
  })

  test("throws on non-integer chainId", () => {
    expect(() =>
      formatKeyId(1.5, "0x0000000000000000000000000000000000000001")
    ).toThrow(Erc8128Error)
  })

  test("throws on NaN chainId", () => {
    expect(() =>
      formatKeyId(NaN, "0x0000000000000000000000000000000000000001")
    ).toThrow(Erc8128Error)
  })

  test("throws on Infinity chainId", () => {
    expect(() =>
      formatKeyId(Infinity, "0x0000000000000000000000000000000000000001")
    ).toThrow(Erc8128Error)
  })
})

describe("parseKeyId", () => {
  test("parses a valid keyid", () => {
    const result = parseKeyId(
      "eip155:1:0x0000000000000000000000000000000000000001"
    )
    expect(result).toEqual({
      chainId: 1,
      address: "0x0000000000000000000000000000000000000001"
    })
  })

  test("parses with large chain ID", () => {
    const result = parseKeyId(
      "eip155:42161:0xabcdef0000000000000000000000000000000001"
    )
    expect(result).toEqual({
      chainId: 42161,
      address: "0xabcdef0000000000000000000000000000000001"
    })
  })

  test("returns null for a non-CAIP prefix", () => {
    expect(
      parseKeyId("legacy:1:0x0000000000000000000000000000000000000001")
    ).toBeNull()
  })

  test("returns null for missing address", () => {
    expect(parseKeyId("eip155:1:")).toBeNull()
  })

  test("returns null for short address", () => {
    expect(parseKeyId("eip155:1:0x0001")).toBeNull()
  })

  test("returns null for address without 0x prefix", () => {
    expect(
      parseKeyId("eip155:1:0000000000000000000000000000000000000001")
    ).toBeNull()
  })

  test("returns null for empty string", () => {
    expect(parseKeyId("")).toBeNull()
  })

  test("returns null for completely invalid format", () => {
    expect(parseKeyId("garbage")).toBeNull()
  })

  test("returns null for missing chain ID", () => {
    expect(
      parseKeyId("eip155::0x0000000000000000000000000000000000000001")
    ).toBeNull()
  })

  test("rejects a non-canonical mixed-case address", () => {
    const result = parseKeyId(
      "eip155:1:0xAbCdEf0000000000000000000000000000000001"
    )
    expect(result).toBeNull()
  })

  test("round-trips with formatKeyId", () => {
    const address = "0xabcdef0000000000000000000000000000000001"
    const keyid = formatKeyId(10, address)
    const parsed = parseKeyId(keyid)
    expect(parsed).toEqual({ chainId: 10, address })
  })
})

describe("formatReplayKey", () => {
  test("keeps empty and short issued nonces in distinct replay keys", () => {
    const keyid = "eip155:1:0x0000000000000000000000000000000000000001"
    expect(formatReplayKey(keyid, "")).toBe(`${keyid}:`)
    expect(formatReplayKey(keyid, "x")).toBe(`${keyid}:x`)
  })

  test("accepts canonical JWK Thumbprint IDs without colliding with Account IDs", () => {
    const keyid = `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${"A".repeat(43)}`
    expect(formatReplayKey(keyid, "nonce")).toBe(`${keyid}:nonce`)
    expect(isJwkThumbprintId(keyid)).toBe(true)
    for (const invalid of [
      keyid.slice(0, -1),
      `${keyid}=`,
      `${keyid.slice(0, -1)}B`
    ]) {
      expect(isJwkThumbprintId(invalid)).toBe(false)
      expect(() => formatReplayKey(invalid, "nonce")).toThrow(Erc8128Error)
    }
  })
})

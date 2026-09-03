import { describe, expect, test } from "bun:test"
import {
  acceptsEip155SignatureScheme,
  formatEip155SignatureKey,
  parseEip155SignatureKey
} from "./signatureKey"

const address = "0x1111111111111111111111111111111111111111" as const

describe("eip155 Signature-Key", () => {
  test("round trips a CAIP-10 account as a Structured Fields member", () => {
    const value = formatEip155SignatureKey(8453, address, "request1")

    expect(value).toBe(
      'request1=eip155;id="eip155:8453:0x1111111111111111111111111111111111111111"'
    )
    expect(parseEip155SignatureKey(value, "request1")).toEqual({
      address,
      chainId: 8453,
      id: `eip155:8453:${address}`,
      label: "request1",
      scheme: "eip155"
    })
  })

  test("recognizes eip155 among advertised schemes", () => {
    expect(acceptsEip155SignatureScheme("jwt, eip155")).toBe(true)
    expect(acceptsEip155SignatureScheme("jwt")).toBe(false)
  })
})

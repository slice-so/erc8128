import { describe, expect, test } from "bun:test"
import {
  formatErc8128ChallengeForPolicy,
  parseErc8128Challenge
} from "./challenge"

describe("ERC-8128 authority challenges", () => {
  test("round trips route authority and recovery parameters", () => {
    const value = formatErc8128ChallengeForPolicy("insufficient_permissions", {
      authority: {
        audience: "https://merchant.example",
        maxDepth: 2,
        maxGrantValiditySec: 3_600,
        permissions: ["orders:create"]
      },
      delegation: { verifyStatuses: async () => [] },
      maxValiditySec: 3_600,
      supportedChains: [8453, 1]
    })

    expect(parseErc8128Challenge(value)).toEqual({
      audience: "https://merchant.example",
      error: "insufficient_permissions",
      maxDepth: 2,
      maxValiditySeconds: 3_600,
      permissions: ["orders:create"],
      supportedChains: [8453, 1]
    })
  })

  test("ignores the removed account parameter", () => {
    expect(
      parseErc8128Challenge('ERC8128 error="bad_signature", account="eoa-only"')
    ).toEqual({ error: "bad_signature" })
  })

  test("formats independent ERC-8395 authority constraints", () => {
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("insufficient_permissions", {
          authority: { permissions: ["orders:create"] }
        })
      )
    ).toMatchObject({ permissions: ["orders:create"] })
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("audience_mismatch", {
          authority: { audience: "https://merchant.example" }
        })
      )
    ).toMatchObject({ audience: "https://merchant.example" })
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("grant_validity_too_long", {
          authority: { maxGrantValiditySec: 3_600 }
        })
      )
    ).toMatchObject({ maxValiditySeconds: 3_600 })
  })

  test("rejects unknown errors and malformed numeric parameters", () => {
    expect(parseErc8128Challenge('ERC8128 error="made_up"')).toBeNull()
    expect(
      parseErc8128Challenge(
        'ERC8128 error="signature_missing", max_depth="zero"'
      )
    ).toEqual({ error: "signature_missing" })
    expect(
      parseErc8128Challenge(
        'erc8128 ERROR="bad_signature", future-param="ignored"'
      )
    ).toEqual({ error: "bad_signature" })
  })

  test("advertises depth only when delegated verification is enabled", () => {
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {
          delegation: { verifyStatuses: async () => [] }
        })
      )
    ).toMatchObject({ maxDepth: 4 })
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {
          principal: "direct"
        })
      )
    ).not.toHaveProperty("maxDepth")
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {})
      )
    ).not.toHaveProperty("maxDepth")
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {
          maxDelegationDepth: 2,
          principal: "delegated"
        })
      )
    ).toMatchObject({ maxDepth: 2 })
  })

  test("advertises the tighter deployment and route depth", () => {
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("delegation_chain_too_long", {
          authority: {
            audience: "https://merchant.example",
            maxDepth: 2,
            permissions: ["orders:create"]
          },
          delegation: {
            maxChainDepth: 4,
            verifyStatuses: async () => []
          }
        })
      )
    ).toMatchObject({ maxDepth: 2 })
  })
})

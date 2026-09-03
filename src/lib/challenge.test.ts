import { describe, expect, test } from "bun:test"
import {
  formatEthHttpSigChallengeForPolicy,
  parseEthHttpSigChallenge
} from "./challenge"

describe("ERC-8128 authority challenges", () => {
  test("round trips route authority and recovery parameters", () => {
    const value = formatEthHttpSigChallengeForPolicy(
      "insufficient_permissions",
      {
        accountVerification: "universal",
        authority: {
          audience: "https://merchant.example",
          maxDepth: 2,
          permissions: ["orders:create"]
        },
        maxValiditySec: 3_600,
        supportedChains: [8453, 1]
      }
    )

    expect(parseEthHttpSigChallenge(value)).toEqual({
      accountVerification: "universal",
      audience: "https://merchant.example",
      error: "insufficient_permissions",
      maxDepth: 2,
      maxValiditySeconds: 3_600,
      permissions: ["orders:create"],
      supportedChains: [1, 8453]
    })
  })

  test("rejects unknown errors and malformed numeric parameters", () => {
    expect(parseEthHttpSigChallenge('eth-http-sig error="made_up"')).toBeNull()
    expect(
      parseEthHttpSigChallenge(
        'eth-http-sig error="signature_missing", max_depth="zero"'
      )
    ).toBeNull()
  })

  test("advertises the effective default depth when delegation is enabled", () => {
    expect(
      parseEthHttpSigChallenge(
        formatEthHttpSigChallengeForPolicy("signature_missing", {})
      )
    ).toMatchObject({ maxDepth: 4 })
    expect(
      parseEthHttpSigChallenge(
        formatEthHttpSigChallengeForPolicy("signature_missing", {
          principal: "direct"
        })
      )
    ).not.toHaveProperty("maxDepth")
  })
})

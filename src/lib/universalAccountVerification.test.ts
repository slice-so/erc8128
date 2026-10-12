import { describe, expect, test } from "bun:test"
import { hashMessage, keccak256, size } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import type { VerifySmartAccountFn } from "../types"
import {
  createUniversalAccountDigestVerifier,
  createUniversalAccountVerifier
} from "./universalAccountVerification"
import { bytesToHex } from "./utilities"

const account = privateKeyToAccount(`0x${"11".repeat(32)}`)
const message = new TextEncoder().encode("universal verification")

// A Slice account's device passkey signing in on a chain where the account
// does not hold it yet: its ERC-1271 signature in an ERC-6492 wrapper whose
// preparation creates the account and hands it the main passkey's approval
// of the device. The vector `@slicekit/wallet` shares with the wallet
// contract tests, which viem's validator accepts there.
const signInAccount = "0x2e2f84d6c2993c514a4C7fEb3232C4A432057939" as const
const signInProof =
  "0x0000000000000000000000002a0937a0b159b78e0c28944d98a96685882e9c400000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000024000000000000000000000000000000000000000000000000000000000000001a1050b3658001e60003d01c0001e01001e20001e01000bbe35d48b4656e2b708bfaa81a9fd39fee9652e03001e80001d01001f60001e03001e04aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa003d0524a706cd33001e0101f2fd7058003980001d0340001e02001e40001d0140001e05000bb58fb922198a436c0c8f1119129b477fc4bddb1d001e80001ec0001e20f2fd7058003a04f2fd7058003a06000b7829d99a4ab98f61d2170f69d386a1f452141fc1001e80001d0120001e80f2fd7058003a01001e021111111111111111111111111111111111111111111111111111111111111111001e08f2fd7058e9ae5c53003501c0001ec0001d0120001e01001e05001e06003e25aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0039617b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a22617070726f76616c222c226f726967696e223a2268747470733a2f2f69642e736c6963652e736f222c2263726f73734f726967696e223a66616c73657d003a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000026502f2fd70580000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001a000000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000000000012000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000007000000000000000000000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000025bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005e7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a226772616e74222c226f726967696e223a2268747470733a2f2f69642e736c6963652e736f222c2263726f73734f726967696e223a66616c73657d00000000000000000000000000000000000000000000000000000000006492649264926492649264926492649264926492649264926492649264926492" as const

describe("universal account verification", () => {
  test("uses strict local recovery only for a code-free EOA", async () => {
    const signature = await account.signMessage({ message: { raw: message } })
    let smartChecks = 0
    const verify = createUniversalAccountVerifier({
      getCode: async () => "0x" as const,
      verifySmartAccount: async () => {
        smartChecks += 1
        return true
      }
    })

    expect(
      await verify({
        address: account.address,
        chainId: 1,
        message: { raw: bytesToHex(message) },
        signature
      })
    ).toBe(true)
    expect(smartChecks).toBe(0)
  })

  test("routes ERC-6492 and code-bearing accounts through smart verification", async () => {
    let codeReads = 0
    let smartChecks = 0
    const accountTypes: string[] = []
    const verify = createUniversalAccountVerifier({
      getCode: async () => {
        codeReads += 1
        return "0xef0100" as const
      },
      verifySmartAccount: async ({ accountType, digest }) => {
        smartChecks += 1
        accountTypes.push(accountType)
        expect(digest).toMatch(/^0x[0-9a-f]{64}$/)
        return true
      }
    })
    const input = {
      address: account.address,
      chainId: 1,
      message: { raw: bytesToHex(message) },
      signature: `0x${"22".repeat(65)}` as const
    }

    expect(await verify(input)).toBe(true)
    expect(codeReads).toBe(1)
    expect(smartChecks).toBe(1)

    expect(
      await verify({
        ...input,
        signature:
          `0x${"22".repeat(65)}6492649264926492649264926492649264926492649264926492649264926492` as const
      })
    ).toBe(true)
    expect(codeReads).toBe(1)
    expect(smartChecks).toBe(2)
    expect(accountTypes).toEqual(["deployed", "counterfactual"])
  })

  test("hands a device passkey's sign-in proof to smart verification as counterfactual, with code and without", async () => {
    expect(size(signInProof)).toBe(1_280)
    expect(keccak256(signInProof)).toBe(
      "0x9896f4c761ada06bffc1695b8db72ee866e1c7c87f87cf69fcf5e44a91842fee"
    )
    const digest = `0x${"5a".repeat(32)}` as const
    for (const code of ["0x", undefined, "0x6000"] as const) {
      let codeReads = 0
      const seen: Parameters<VerifySmartAccountFn>[0][] = []
      const dependencies = {
        getCode: async () => {
          codeReads += 1
          return code
        },
        verifySmartAccount: async (
          input: Parameters<VerifySmartAccountFn>[0]
        ) => {
          seen.push(input)
          return true
        }
      }
      const signed = {
        address: signInAccount,
        chainId: 1,
        signature: signInProof
      }
      const raw = { raw: bytesToHex(message) }
      expect(
        await createUniversalAccountVerifier(dependencies)({
          ...signed,
          message: raw
        })
      ).toBe(true)
      expect(
        await createUniversalAccountDigestVerifier(dependencies)({
          ...signed,
          digest
        })
      ).toBe(true)
      // The whole proof, unopened, for the caller's ERC-6492 validation,
      // which prepares the account before it asks it. The wrapper alone
      // decides: the account's code is not read.
      expect(seen).toEqual([
        {
          ...signed,
          accountType: "counterfactual",
          digest: hashMessage(raw),
          message: raw
        },
        {
          ...signed,
          accountType: "counterfactual",
          digest,
          message: { raw: digest }
        }
      ])
      expect(codeReads).toBe(0)
    }
    // The caller's answer is the answer.
    for (const [answer, expected] of [
      [async () => false, false],
      [
        async () => {
          throw new Error("offline")
        },
        "unavailable"
      ]
    ] as const)
      expect(
        await createUniversalAccountDigestVerifier({
          getCode: async () => "0x6000" as const,
          verifySmartAccount: answer
        })({
          address: signInAccount,
          chainId: 1,
          digest,
          signature: signInProof
        })
      ).toBe(expected)
  })

  test("never falls back to ECDSA recovery for a code-bearing account", async () => {
    const signature = await account.signMessage({ message: { raw: message } })
    const verify = createUniversalAccountVerifier({
      getCode: async () => "0xef0100" as const,
      verifySmartAccount: async () => false
    })

    expect(
      await verify({
        address: account.address,
        chainId: 1,
        message: { raw: bytesToHex(message) },
        signature
      })
    ).toBe(false)
  })

  test("reports code and smart-account RPC failures as unavailable", async () => {
    const input = {
      address: account.address,
      chainId: 1,
      message: { raw: bytesToHex(message) },
      signature: `0x${"22".repeat(65)}` as const
    }
    expect(
      await createUniversalAccountVerifier({
        getCode: async () => {
          throw new Error("offline")
        },
        verifySmartAccount: async () => true
      })(input)
    ).toBe("unavailable")
    expect(
      await createUniversalAccountVerifier({
        getCode: async () => "0x01" as const,
        verifySmartAccount: async () => {
          throw new Error("offline")
        }
      })(input)
    ).toBe("unavailable")
  })
})

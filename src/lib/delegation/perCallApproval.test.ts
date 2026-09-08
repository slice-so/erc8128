import { describe, expect, test } from "bun:test"
import {
  buildPerCallApprovalGrant,
  MAX_PER_CALL_APPROVAL_VALIDITY_SECONDS
} from "./perCallApproval"

describe("ERC-8395 per-call approvals", () => {
  test("builds a short-lived, non-replayable proposal-bound grant", () => {
    const proposalHash = `0x${"22".repeat(32)}` as const
    const prepared = buildPerCallApprovalGrant({
      issuer: {
        address: "0x1111111111111111111111111111111111111111",
        chainId: 8453
      },
      delegate: {
        address: "0x3333333333333333333333333333333333333333",
        chainId: 8453
      },
      audiences: ["https://merchant.example"],
      delegateProfile: "erc8128-eoa",
      remainingDelegations: 2,
      proposalHash,
      permission: "orders:create",
      epoch: 7,
      validAfter: 1_800_000_000,
      validUntil: 1_800_000_300,
      maxRequestValiditySeconds: 60
    })

    expect(prepared.grant).toMatchObject({
      id: proposalHash,
      permissions: ["orders:create"],
      requireNonReplayable: true
    })
    expect(prepared.grant.requiredComponents).toContain("content-digest")
    expect(() =>
      buildPerCallApprovalGrant({
        issuer: {
          address: "0x1111111111111111111111111111111111111111",
          chainId: 8453
        },
        delegate: {
          address: "0x3333333333333333333333333333333333333333",
          chainId: 8453
        },
        audiences: ["https://merchant.example"],
        delegateProfile: "erc8128-eoa",
        remainingDelegations: 2,
        proposalHash,
        permission: "orders:create",
        epoch: 7,
        validAfter: 1_800_000_000,
        validUntil: 1_800_000_000 + MAX_PER_CALL_APPROVAL_VALIDITY_SECONDS + 1,
        maxRequestValiditySeconds: 60
      })
    ).toThrow("fifteen minutes")
  })
})

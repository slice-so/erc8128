import { describe, expect, test } from "bun:test"
import {
  buildPerCallApprovalGrant,
  MAX_PER_CALL_APPROVAL_VALIDITY_SECONDS
} from "./delegation/perCallApproval"
import {
  createContentAddressedPermission,
  parseContentAddressedPermission,
  verifyContentAddressedPermission
} from "./permissionDefinition"

const definition = new TextEncoder().encode(
  JSON.stringify({ display: { summary: "Create this exact order" } })
)

describe("ERC-8395 authorization patterns", () => {
  test("binds permission strings to the exact published bytes", async () => {
    const permission = await createContentAddressedPermission(definition)

    expect(parseContentAddressedPermission(permission)).not.toBeNull()
    expect(await verifyContentAddressedPermission(permission, definition)).toBe(
      true
    )
    expect(
      await verifyContentAddressedPermission(
        permission,
        new TextEncoder().encode("changed")
      )
    ).toBe(false)
  })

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
      delegateIsEOA: true,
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
        delegateIsEOA: true,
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

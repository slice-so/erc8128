import type {
  CoveredComponent,
  PerCallApprovalGrantArgs,
  PreparedDelegationGrant
} from "../../types"
import {
  componentIdentifierEquals,
  normalizeComponentIdentifier
} from "../engine/componentIdentifier"
import { buildDelegationGrant } from "./createDelegationGrant"

export const MAX_PER_CALL_APPROVAL_VALIDITY_SECONDS = 15 * 60

/** Build the one-shot grant used to approve one content-addressed request. */
export function buildPerCallApprovalGrant(
  args: PerCallApprovalGrantArgs
): PreparedDelegationGrant {
  const {
    permission,
    proposalHash,
    requiredComponents: requestedComponents,
    ...grant
  } = args
  if (
    grant.validUntil - (grant.validAfter ?? Math.floor(Date.now() / 1_000)) >
    MAX_PER_CALL_APPROVAL_VALIDITY_SECONDS
  ) {
    throw new Error("Per-call approval validity exceeds fifteen minutes.")
  }
  if (!/^[\x21-\x7e]{1,256}$/.test(permission)) {
    throw new Error("Per-call approval permission is invalid.")
  }
  const requiredComponents: CoveredComponent[] = ["content-digest"]
  for (const component of requestedComponents ?? []) {
    const normalized = normalizeComponentIdentifier(component)
    if (
      !requiredComponents.some((existing) =>
        componentIdentifierEquals(existing, normalized)
      )
    ) {
      requiredComponents.push(normalized)
    }
  }
  return buildDelegationGrant({
    ...grant,
    id: proposalHash,
    permissions: [permission],
    requiredComponents,
    requireNonReplayable: true
  })
}

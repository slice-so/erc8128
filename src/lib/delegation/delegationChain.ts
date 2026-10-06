import { keccak_256 } from "@noble/hashes/sha3.js"
import type {
  AudiencePermission,
  ComponentIdentifier,
  DelegationAudiencePolicy,
  DelegationFieldResolution,
  Hex,
  ParsedDelegationField,
  ResolvedDelegationChain
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { bytesToHex } from "../utilities"
import { computeDelegateId } from "./delegateProfile"
import {
  assertDelegationChainDepth,
  computeDelegationProofMessage,
  createTextHasher,
  decodeDelegationField,
  parseDelegationComponent,
  validateDelegationStructure
} from "./delegationField"
import { ZERO_DELEGATION_PARENT } from "./limits"
import { resolveDelegationRevocations } from "./revocation"

export const DEFAULT_MAX_DELEGATION_CHAIN_DEPTH = 4

export function effectiveDelegationChainDepth(
  deploymentMaximum?: number,
  routeMaximum?: number,
  independentRouteMaximum?: number
): number {
  return Math.min(
    deploymentMaximum ?? DEFAULT_MAX_DELEGATION_CHAIN_DEPTH,
    ...(routeMaximum === undefined ? [] : [routeMaximum]),
    ...(independentRouteMaximum === undefined ? [] : [independentRouteMaximum])
  )
}

/**
 * Resolve a chain's effective authority, continuity, and attenuation. Each
 * grant is validated here, since `parsed` may not come from
 * `parseDelegationField`.
 */
export function resolveDelegationChain(
  parsed: ParsedDelegationField,
  maximumDepth = DEFAULT_MAX_DELEGATION_CHAIN_DEPTH
): ResolvedDelegationChain {
  assertDelegationChainDepth(parsed.chain.links.length, maximumDepth)
  const delegateIds = parsed.chain.links.map(({ grant }) => {
    validateDelegationStructure(grant)
    return computeDelegateId(grant)
  })
  return resolveDecodedChain(parsed, delegateIds).chain
}

/**
 * Parse and resolve a received field once per request. Every link is
 * structurally validated once while decoding, its depth limited before
 * decoding, and its digest computed once for continuity and proofs.
 */
export function resolveDelegationField(
  fieldValue: string,
  policy: DelegationAudiencePolicy,
  maximumDepth: number
): DelegationFieldResolution {
  const { links, delegateIds, linkSizes } = decodeDelegationField(
    fieldValue,
    policy,
    maximumDepth
  )
  return {
    ...resolveDecodedChain({ chain: { links }, fieldValue }, delegateIds),
    linkSizes
  }
}

/**
 * `delegateIds` holds each validated link's Delegate ID, root to leaf; the
 * caller has already applied the depth limit.
 */
function resolveDecodedChain(
  parsed: ParsedDelegationField,
  delegateIds: string[]
): Omit<DelegationFieldResolution, "linkSizes"> {
  const { links } = parsed.chain
  const first = links[0]
  if (first === undefined) {
    throw new Erc8128Error("PARSE_ERROR", "Delegation Chain is empty.")
  }
  if (first.grant.parentGrantHash !== ZERO_DELEGATION_PARENT) discontinuous()

  const revocations = resolveDelegationRevocations(parsed.chain)
  const hashText = createTextHasher()
  const proofMessages: Uint8Array[] = []
  const grantDigests: Hex[] = []
  for (const [index, link] of links.entries()) {
    const revocation = revocations[index]
    if (revocation === undefined) {
      throw new Erc8128Error("PARSE_ERROR", "Missing grant revocation context.")
    }
    // Each digest in its own domain: a child's parentGrantHash and a JWK
    // child's registry handle bind the parent's signing chain ID too.
    const message = computeDelegationProofMessage(
      link,
      revocation.revocationAccount,
      hashText
    )
    proofMessages.push(message)
    grantDigests.push(bytesToHex(keccak_256(message)))
  }
  let effectiveRequiredComponents = first.grant.requiredComponents.map(
    parseDelegationComponent
  )
  let effectiveMaxRequestValiditySeconds = first.grant.maxRequestValiditySeconds
  let effectiveRequireNonReplayable = first.grant.requireNonReplayable
  let effectiveAudiencePermissions = copyEntries(
    first.grant.audiencePermissions
  )

  for (let index = 1; index < links.length; index += 1) {
    const parent = links[index - 1]
    const child = links[index]
    if (parent === undefined || child === undefined) discontinuous()
    if (
      child.grant.issuer !== delegateIds[index - 1] ||
      child.grant.parentGrantHash !== grantDigests[index - 1]
    ) {
      discontinuous()
    }
    if (
      !attenuatesPermissions(
        child.grant.audiencePermissions,
        effectiveAudiencePermissions
      ) ||
      child.grant.validAfter < parent.grant.validAfter ||
      child.grant.validUntil > parent.grant.validUntil ||
      child.grant.maxRequestValiditySeconds >
        effectiveMaxRequestValiditySeconds ||
      child.grant.remainingDelegations >= parent.grant.remainingDelegations
    ) {
      attenuation()
    }
    effectiveMaxRequestValiditySeconds = child.grant.maxRequestValiditySeconds
    effectiveRequireNonReplayable =
      effectiveRequireNonReplayable || child.grant.requireNonReplayable
    effectiveAudiencePermissions = copyEntries(child.grant.audiencePermissions)
    effectiveRequiredComponents = unionComponents(
      effectiveRequiredComponents,
      child.grant.requiredComponents.map(parseDelegationComponent)
    )
  }

  return {
    chain: {
      ...parsed,
      effectiveAudiences: effectiveAudiencePermissions.map(
        ({ audience }) => audience
      ),
      effectiveRequiredComponents,
      effectiveMaxRequestValiditySeconds,
      effectiveRequireNonReplayable,
      effectiveAudiencePermissions,
      grantDigests,
      revocations
    },
    delegateIds,
    proofMessages
  }
}

/** Every child Audience is a parent Audience, holding a subset of its tokens there. */
function attenuatesPermissions(
  child: readonly AudiencePermission[],
  parent: readonly AudiencePermission[]
): boolean {
  const allowed = new Map(
    parent.map(({ audience, permissions }) => [audience, new Set(permissions)])
  )
  return child.every(({ audience, permissions }) => {
    const tokens = allowed.get(audience)
    return (
      tokens !== undefined &&
      permissions.every((permission) => tokens.has(permission))
    )
  })
}

function copyEntries(
  entries: readonly AudiencePermission[]
): AudiencePermission[] {
  return entries.map(({ audience, permissions }) => ({
    audience,
    permissions: [...permissions]
  }))
}

function unionComponents(
  left: readonly ComponentIdentifier[],
  right: readonly ComponentIdentifier[]
): ComponentIdentifier[] {
  const result = [...left]
  const serialized = new Set(left.map((component) => JSON.stringify(component)))
  for (const component of right) {
    const key = JSON.stringify(component)
    if (!serialized.has(key)) {
      result.push(component)
      serialized.add(key)
    }
  }
  return result
}

function discontinuous(): never {
  throw new Erc8128Error(
    "DELEGATION_CHAIN_DISCONTINUOUS",
    "Delegation Chain continuity is invalid."
  )
}

function attenuation(): never {
  throw new Erc8128Error(
    "DELEGATION_ATTENUATION_VIOLATION",
    "Delegation child broadens its parent authority."
  )
}

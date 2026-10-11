import { keccak_256 } from "@noble/hashes/sha3.js"
import type {
  AudienceScope,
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
  for (const [index, { grant }] of links.entries()) {
    const revocation = revocations[index]
    if (revocation === undefined) {
      throw new Erc8128Error("PARSE_ERROR", "Missing grant revocation context.")
    }
    const message = computeDelegationProofMessage(
      grant,
      revocation.revocationAccount.chainId,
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
  let effectiveAudienceScopes = copyEntries(first.grant.audienceScopes)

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
      !attenuatesScopes(child.grant.audienceScopes, effectiveAudienceScopes) ||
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
    effectiveAudienceScopes = copyEntries(child.grant.audienceScopes)
    effectiveRequiredComponents = unionComponents(
      effectiveRequiredComponents,
      child.grant.requiredComponents.map(parseDelegationComponent)
    )
  }

  return {
    chain: {
      ...parsed,
      effectiveAudiences: effectiveAudienceScopes.map(
        ({ audience }) => audience
      ),
      effectiveRequiredComponents,
      effectiveMaxRequestValiditySeconds,
      effectiveRequireNonReplayable,
      effectiveAudienceScopes,
      grantDigests,
      revocations
    },
    delegateIds,
    proofMessages
  }
}

/** Every child Audience is a parent Audience, holding a subset of its tokens there. */
function attenuatesScopes(
  child: readonly AudienceScope[],
  parent: readonly AudienceScope[]
): boolean {
  const allowed = new Map(
    parent.map(({ audience, scopes }) => [audience, new Set(scopes)])
  )
  return child.every(({ audience, scopes }) => {
    const tokens = allowed.get(audience)
    return tokens !== undefined && scopes.every((scope) => tokens.has(scope))
  })
}

function copyEntries(entries: readonly AudienceScope[]): AudienceScope[] {
  return entries.map(({ audience, scopes }) => ({
    audience,
    scopes: [...scopes]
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

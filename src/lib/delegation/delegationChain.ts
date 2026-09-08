import type {
  ComponentIdentifier,
  ParsedDelegationField,
  ResolvedDelegationChain
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { getDelegateId } from "./delegateProfile"
import {
  hashDelegation,
  parseDelegationComponent,
  ZERO_DELEGATION_PARENT
} from "./delegationField"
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

export function resolveDelegationChain(
  parsed: ParsedDelegationField,
  maximumDepth = DEFAULT_MAX_DELEGATION_CHAIN_DEPTH
): ResolvedDelegationChain {
  if (
    !Number.isSafeInteger(maximumDepth) ||
    maximumDepth <= 0 ||
    parsed.chain.links.length > maximumDepth
  ) {
    throw new Erc8128Error(
      "DELEGATION_CHAIN_TOO_LONG",
      "Delegation Chain exceeds the configured depth."
    )
  }
  const first = parsed.chain.links[0]
  if (first === undefined) {
    throw new Erc8128Error("PARSE_ERROR", "Delegation Chain is empty.")
  }
  if (first.grant.parentGrantHash !== ZERO_DELEGATION_PARENT) discontinuous()

  const revocations = resolveDelegationRevocations(parsed.chain)
  let effectiveAudiences = [...first.grant.audiences]
  let effectiveRequiredComponents = first.grant.requiredComponents.map(
    parseDelegationComponent
  )
  let effectiveMaxRequestValiditySeconds = first.grant.maxRequestValiditySeconds
  let effectiveRequireNonReplayable = first.grant.requireNonReplayable
  let effectivePermissions = [...first.grant.permissions]

  for (let index = 1; index < parsed.chain.links.length; index += 1) {
    const parent = parsed.chain.links[index - 1]
    const child = parsed.chain.links[index]
    if (parent === undefined || child === undefined) discontinuous()
    if (
      child.grant.issuer !== getDelegateId(parent.grant) ||
      child.grant.parentGrantHash !==
        hashDelegation(parent.grant, revocations[index - 1]?.revocationAccount)
    ) {
      discontinuous()
    }
    if (
      !isSubset(child.grant.audiences, effectiveAudiences) ||
      !isSubset(child.grant.permissions, effectivePermissions) ||
      child.grant.validAfter < parent.grant.validAfter ||
      child.grant.validUntil > parent.grant.validUntil ||
      child.grant.maxRequestValiditySeconds >
        effectiveMaxRequestValiditySeconds ||
      child.grant.remainingDelegations >= parent.grant.remainingDelegations
    ) {
      attenuation()
    }
    effectiveAudiences = [...child.grant.audiences]
    effectiveMaxRequestValiditySeconds = child.grant.maxRequestValiditySeconds
    effectiveRequireNonReplayable =
      effectiveRequireNonReplayable || child.grant.requireNonReplayable
    effectivePermissions = [...child.grant.permissions]
    effectiveRequiredComponents = unionComponents(
      effectiveRequiredComponents,
      child.grant.requiredComponents.map(parseDelegationComponent)
    )
  }

  return {
    ...parsed,
    effectiveAudiences,
    effectiveRequiredComponents,
    effectiveMaxRequestValiditySeconds,
    effectiveRequireNonReplayable,
    effectivePermissions
  }
}

function isSubset(
  child: readonly string[],
  parent: readonly string[]
): boolean {
  const allowed = new Set(parent)
  return child.every((value) => allowed.has(value))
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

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

/**
 * Received fields resolved in this instance, least recently used first,
 * bounded by count and by their header values' total length. Only fields
 * that resolved are kept: a field repeats for as long as its grants last.
 */
const MAX_RESOLVED_FIELDS = 256
const MAX_RESOLVED_FIELD_CHARACTERS = 4 * 1024 * 1024
const resolvedFields = new Map<string, DelegationFieldResolution>()
let resolvedFieldCharacters = 0

/** The deployment's maximum depth, lowered by the route's own. */
export function effectiveDelegationChainDepth(
  deploymentMaximum?: number,
  routeMaximum?: number
): number {
  return Math.min(
    deploymentMaximum ?? DEFAULT_MAX_DELEGATION_CHAIN_DEPTH,
    ...(routeMaximum === undefined ? [] : [routeMaximum])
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
 * `resolveDelegationField` for a field a verifier received, decoded once per
 * instance: the same header value under the same policy and depth answers
 * the frozen resolution its first request made. A field that fails is
 * decoded again each time.
 */
export function resolveReceivedDelegationField(
  fieldValue: string,
  policy: DelegationAudiencePolicy,
  maximumDepth: number
): DelegationFieldResolution {
  const key = `${maximumDepth}${policy.allowLoopbackAudiences === true ? "L" : "S"}${fieldValue}`
  const cached = resolvedFields.get(key)
  if (cached !== undefined) {
    resolvedFields.delete(key)
    resolvedFields.set(key, cached)
    return cached
  }
  const resolution = deepFreeze(
    resolveDelegationField(fieldValue, policy, maximumDepth)
  )
  if (key.length <= MAX_RESOLVED_FIELD_CHARACTERS) {
    resolvedFields.set(key, resolution)
    resolvedFieldCharacters += key.length
    for (const oldest of resolvedFields.keys()) {
      if (
        resolvedFields.size <= MAX_RESOLVED_FIELDS &&
        resolvedFieldCharacters <= MAX_RESOLVED_FIELD_CHARACTERS
      )
        break
      resolvedFields.delete(oldest)
      resolvedFieldCharacters -= oldest.length
    }
  }
  return resolution
}

/**
 * Freezes the resolution's objects and arrays, which every later request
 * with its field shares. Byte arrays can't be frozen.
 */
function deepFreeze<Value>(value: Value): Value {
  if (
    typeof value === "object" &&
    value !== null &&
    !ArrayBuffer.isView(value) &&
    !Object.isFrozen(value)
  ) {
    Object.freeze(value)
    for (const member of Object.values(value)) deepFreeze(member)
  }
  return value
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

import { buildAcceptSignatureHeader } from "./lib/acceptSignature"
import { getAudienceScopes } from "./lib/delegation/audienceScopes"
import {
  isEthereumDelegateProfile,
  SUPPORTED_REGISTERED_DELEGATE_PROFILES,
  verifyRegisteredDelegateSignature
} from "./lib/delegation/delegateProfile"
import {
  effectiveDelegationChainDepth,
  resolveDelegationField
} from "./lib/delegation/delegationChain"
import {
  DELEGATION_COMPONENT,
  DELEGATION_FIELD_NAME,
  normalizeAudienceOrigin,
  TAG_DELEGATED,
  TAG_REQUEST
} from "./lib/delegation/delegationField"
import { MAX_DELEGATION_CHAIN_DEPTH } from "./lib/delegation/limits"
import { isMlDsaDelegateProfile } from "./lib/delegation/mlDsa"
import { Erc8128Error, VerificationUnavailableError } from "./lib/Erc8128Error"
import {
  verifyCanonicalEoaDigestSignature,
  verifyCanonicalEoaSignature
} from "./lib/ecdsa"
import {
  componentIdentifierEquals,
  includesComponent
} from "./lib/engine/componentIdentifier"
import { verifyContentDigest } from "./lib/engine/contentDigest"
import { createSignatureBaseMinimal } from "./lib/engine/createSignatureBase"
import { selectSignatureFromHeaders } from "./lib/engine/signatureHeaders"
import { getMessageHash } from "./lib/invalidation"
import { isJwkThumbprintId, parseKeyId } from "./lib/keyId"
import { requiredRequestBoundComponents } from "./lib/policies/isRequestBound"
import {
  ensureAuthority,
  normalizeClassBoundPolicies,
  normalizeComponentsList
} from "./lib/policies/normalizePolicies"
import { requiredCoveredHeadersForRequest } from "./lib/policies/requiredCoveredHeaders"
import {
  acceptsReplayable,
  requiresReplayableInvalidation,
  SHORT_REPLAYABLE_MAX_VALIDITY_SEC
} from "./lib/replayable"
import {
  base64Decode,
  bytesToHex,
  hexToBytes,
  readBodyBytes,
  sanitizeUrl,
  unixNow
} from "./lib/utilities"
import {
  buildAttempts,
  DEFAULT_MAX_SIGNATURE_VERIFICATIONS,
  DEFAULT_MAX_VALIDITY_SEC,
  runNonceChecks,
  runTimeChecks
} from "./lib/verifyUtils"
import type {
  Attempt,
  ComponentIdentifier,
  DelegationAudiencePolicy,
  DelegationFieldResolution,
  DelegationLink,
  Hex,
  NoncePlan,
  SelectedSignature,
  VerifyCandidate,
  VerifyDigestFn,
  VerifyMessageFn,
  VerifyRequestArgs,
  VerifyResult
} from "./types"

const DEFAULT_GRANT_CACHE_TTL_SEC = 60

type ParsedKeyId = NonNullable<ReturnType<typeof parseKeyId>>
type Failure = Extract<VerifyResult, { ok: false }>
type RequestShape = {
  hasQuery: boolean
  hasBody: boolean
  hasContentDigest: boolean
  hasContentType: boolean
}
type AccountVerificationBudget = { remaining: number }
type DelegationOutcome = DelegationFieldResolution | { failure: Failure }

export async function verifyRequest(
  args: VerifyRequestArgs
): Promise<VerifyResult> {
  const { request, verifyMessage, verifyDigest, nonceStore, policy = {} } = args
  const signatureInputHeader = request.headers.get("signature-input")
  const signatureHeader = request.headers.get("signature")
  if (!signatureInputHeader || !signatureHeader) {
    return { ok: false, reason: "signature_missing" }
  }
  const selected = selectSignatureFromHeaders({
    signatureInputHeader,
    signatureHeader
  })
  if (!selected.ok) return selected.result

  const candidates = selected.selected.filter(
    ({ params }) => params.tag === TAG_REQUEST || params.tag === TAG_DELEGATED
  )
  if (candidates.length === 0) {
    return { ok: false, reason: "no_acceptable_signature" }
  }
  const maximumCandidates = positiveInteger(
    policy.maxSignatureVerifications,
    DEFAULT_MAX_SIGNATURE_VERIFICATIONS
  )
  if (candidates.length > maximumCandidates) {
    return { ok: false, reason: "signature_too_large" }
  }
  if (!hasValidOptionalPolicyLimits(policy)) {
    return {
      ok: false,
      reason: "signature_verification_unavailable",
      detail:
        "Verification policy contains invalid numeric limits or an invalid nonce policy."
    }
  }

  const policyNow = policy.now?.()
  const now = finiteNonNegativeNumber(policyNow) ? policyNow : unixNow()
  const skew = finiteNonNegativeNumber(policy.clockSkewSec)
    ? policy.clockSkewSec
    : 30
  sanitizeUrl(request.url)
  const bodyBytes =
    request.body === null ? new Uint8Array() : await readBodyBytes(request)
  const shape: RequestShape = {
    hasQuery: true,
    hasBody: bodyBytes.length > 0,
    hasContentDigest: request.headers.has("content-digest"),
    hasContentType: request.headers.has("content-type")
  }
  let requestBoundExtras: ComponentIdentifier[]
  let requiredWhenPresent: ComponentIdentifier[]
  let requestBoundRequired: ComponentIdentifier[]
  try {
    requestBoundExtras = normalizeComponentsList(
      policy.additionalRequestBoundComponents
    )
    const requiredHeaders = requiredCoveredHeadersForRequest(
      request,
      policy.requiredCoveredHeadersWhenPresent
    )
    const routeComponents = normalizeComponentsList([
      ...requestBoundExtras,
      ...requiredHeaders
    ])
    const requiresDigest =
      shape.hasBody ||
      shape.hasContentDigest ||
      policy.contentDigest === "required" ||
      routeComponents.some((component) =>
        componentIdentifierEquals(component, "content-digest")
      )
    const requiresContentType =
      shape.hasContentType ||
      routeComponents.some((component) =>
        componentIdentifierEquals(component, "content-type")
      )
    requiredWhenPresent = normalizeComponentsList([
      ...requiredHeaders,
      ...(requiresDigest ? (["content-digest"] as const) : []),
      ...(requiresContentType ? (["content-type"] as const) : [])
    ])
    requestBoundRequired = normalizeComponentsList([
      ...requiredRequestBoundComponents({ hasBody: false, hasQuery: true }),
      ...routeComponents.filter(
        (component) =>
          !componentIdentifierEquals(component, "content-digest") &&
          !componentIdentifierEquals(component, "content-type")
      ),
      ...(requiresDigest ? (["content-digest"] as const) : []),
      ...(requiresContentType ? (["content-type"] as const) : [])
    ])
  } catch {
    return {
      ok: false,
      reason: "signature_verification_unavailable",
      detail: "Verification policy contains invalid required headers."
    }
  }
  const classBoundPolicies = normalizeClassBoundPolicies(
    policy.classBoundPolicies
  ).map(ensureAuthority)
  const maximumChainDepth = effectiveDelegationChainDepth(
    policy.delegation?.maxChainDepth,
    policy.maxDelegationDepth
  )

  if (args.setHeaders) {
    try {
      args.setHeaders(
        "Accept-Signature",
        buildAcceptSignatureHeader({
          requestBoundRequired,
          allowReplayable: acceptsReplayable(policy),
          includeDelegated:
            policy.delegation !== undefined &&
            policy.disableDelegatedSignatures !== true,
          registeredDelegateProfiles:
            policy.delegation?.registeredDelegateProfiles ??
            SUPPORTED_REGISTERED_DELEGATE_PROFILES
        })
      )
    } catch {
      // Advisory response headers cannot affect authentication.
    }
  }

  // Every delegated candidate shares this request's delegation field and
  // policy, so the field is parsed and resolved at most once per raw value,
  // and `validateChain` receives that one resolution object.
  const delegationOutcomes = new Map<string, DelegationOutcome>()
  const resolveDelegation = (
    fieldValue: string,
    audiencePolicy: DelegationAudiencePolicy
  ): DelegationOutcome => {
    let outcome = delegationOutcomes.get(fieldValue)
    if (outcome === undefined) {
      outcome = resolveRequestDelegation(
        fieldValue,
        audiencePolicy,
        maximumChainDepth
      )
      delegationOutcomes.set(fieldValue, outcome)
    }
    return outcome
  }
  const context = {
    request,
    bodyBytes,
    shape,
    requestBoundExtras,
    requestBoundRequired,
    requiredWhenPresent,
    classBoundPolicies,
    maximumChainDepth,
    resolveDelegation,
    verifyMessage,
    verifyDigest,
    nonceStore,
    policy,
    now,
    skew
  }
  let firstFailure: Failure | null = null
  let firstUnavailable: Failure | null = null
  for (const candidate of candidates) {
    const failure = validateCandidateEnvelope(candidate)
    if (failure) {
      firstFailure ??= failure
      continue
    }
    const key = parseKeyId(candidate.params.keyid)
    if (key === null && candidate.params.tag === TAG_REQUEST) {
      firstFailure ??= { ok: false, reason: "invalid_keyid" }
      continue
    }
    if (
      candidate.params.tag === TAG_REQUEST &&
      key !== null &&
      policy.supportedChains !== undefined &&
      !policy.supportedChains.includes(key.chainId)
    ) {
      firstFailure ??= { ok: false, reason: "unsupported_chain" }
      continue
    }
    // Two calls for the candidate's own signature, plus one for each grant
    // proof of its chain, set once the chain is resolved (ERC-8395 §4.1).
    const accountVerificationBudget: AccountVerificationBudget = {
      remaining: positiveInteger(policy.maxAccountVerificationCalls, 2)
    }
    const outcome =
      candidate.params.tag === TAG_DELEGATED
        ? await verifyDelegatedCandidate({
            ...context,
            accountVerificationBudget,
            candidate: { candidate, key }
          })
        : await verifyBaseCandidate({
            ...context,
            accountVerificationBudget,
            candidate: { candidate, key }
          })
    if (outcome.ok) return outcome
    firstFailure ??= outcome
    if (isUnavailableFailure(outcome)) firstUnavailable ??= outcome
  }
  return (
    firstUnavailable ??
    firstFailure ?? { ok: false, reason: "no_acceptable_signature" }
  )
}

function validateCandidateEnvelope(
  candidate: SelectedSignature
): Failure | null {
  if (candidate.sigB64 === undefined) {
    return { ok: false, reason: "signature_input_invalid" }
  }
  if (
    candidate.params.tag === TAG_REQUEST &&
    candidate.params.alg !== undefined
  ) {
    return { ok: false, reason: "unsupported_algorithm" }
  }
  return null
}

async function verifyBaseCandidate(
  args: CommonCandidateArgs
): Promise<VerifyResult> {
  const { candidate, key } = args.candidate
  if (key === null) return { ok: false, reason: "invalid_keyid" }
  // Delegation is an attenuated way to act for a principal, never a route
  // requirement. A direct principal can always exercise its own authority.
  const built = buildAttempts([args.candidate], {
    ...args.shape,
    requestBoundExtras: args.requestBoundExtras,
    requestBoundRequired: args.requestBoundRequired,
    requiredWhenPresent: args.requiredWhenPresent,
    classBoundPolicies: args.classBoundPolicies
  })
  const attempt = built.attempts[0]
  if (!attempt) return { ok: false, reason: "insufficient_coverage" }
  const common = await validateRequestCandidate({
    ...args,
    attempt,
    allowReplayable: acceptsReplayable(args.policy)
  })
  if ("failure" in common) return common.failure

  const invalidationFailure = await validateReplayableInvalidation(
    args.policy,
    candidate,
    common.signatureBase
  )
  if (invalidationFailure) return invalidationFailure

  const proof = await verifyAccountSignature(args, {
    key,
    mode: candidate.params.mode,
    signature: common.signature,
    signatureBase: common.signatureBase
  })
  if (proof === "unavailable") {
    return { ok: false, reason: "signature_verification_unavailable" }
  }
  if (!proof) return { ok: false, reason: "bad_signature" }

  const nonceFailure = await consumeNonce(common.noncePlan)
  if (nonceFailure) return nonceFailure
  return {
    ok: true,
    principal: key,
    signer: key,
    delegated: false,
    label: candidate.label,
    components: candidate.components,
    params: candidate.params,
    replay: common.replayable ? "replayable" : "non-replayable",
    binding: attempt.kind,
    signature: common.signature,
    signatureBase: common.signatureBase
  }
}

async function verifyDelegatedCandidate(
  args: CommonCandidateArgs
): Promise<VerifyResult> {
  const delegationPolicy = args.policy.delegation
  if (
    delegationPolicy === undefined ||
    args.policy.disableDelegatedSignatures === true
  ) {
    return { ok: false, reason: "unsupported_delegation" }
  }
  const fieldValue = args.request.headers.get(DELEGATION_FIELD_NAME)
  if (!fieldValue) return { ok: false, reason: "bad_delegation_field" }

  const resolution = args.resolveDelegation(fieldValue, delegationPolicy)
  if ("failure" in resolution) return { ...resolution.failure }
  const { chain, delegateIds, proofMessages } = resolution
  const root = chain.chain.links[0]?.grant
  const leaf = chain.chain.links.at(-1)?.grant
  if (root === undefined || leaf === undefined) {
    return { ok: false, reason: "bad_delegation_field" }
  }
  args.accountVerificationBudget.remaining = positiveInteger(
    args.policy.maxAccountVerificationCalls,
    2 + chain.chain.links.length
  )
  const registeredProfiles: readonly string[] =
    delegationPolicy.registeredDelegateProfiles ??
    SUPPORTED_REGISTERED_DELEGATE_PROFILES
  if (
    chain.chain.links.some(
      ({ grant }) =>
        !isEthereumDelegateProfile(grant.delegateProfile) &&
        !registeredProfiles.includes(grant.delegateProfile)
    )
  ) {
    return { ok: false, reason: "unsupported_delegate_profile" }
  }
  const ethereumLeaf = isEthereumDelegateProfile(leaf.delegateProfile)
  const leafKey = args.candidate.key
  const requestParams = args.candidate.candidate.params
  if (
    ethereumLeaf ? leafKey === null : !isJwkThumbprintId(requestParams.keyid)
  ) {
    return { ok: false, reason: "invalid_keyid" }
  }
  if (requestParams.keyid !== delegateIds.at(-1)) {
    return { ok: false, reason: "delegate_mismatch" }
  }
  // Ethereum profiles and JWS algorithms (ML-DSA) omit `alg`; an HTTP
  // Signature Algorithm may name its own.
  if (
    requestParams.alg !== undefined &&
    (ethereumLeaf ||
      isMlDsaDelegateProfile(leaf.delegateProfile) ||
      requestParams.alg !== leaf.delegateProfile)
  ) {
    return { ok: false, reason: "unsupported_algorithm" }
  }
  if (
    ethereumLeaf &&
    leafKey !== null &&
    args.policy.supportedChains !== undefined &&
    !args.policy.supportedChains.includes(leafKey.chainId)
  ) {
    return { ok: false, reason: "unsupported_chain" }
  }

  for (const link of chain.chain.links) {
    const timeFailure = validateGrantTime({
      link,
      now: args.now,
      skew: args.skew,
      maximum: delegationPolicy.maxGrantValiditySec
    })
    if (timeFailure) return timeFailure
  }
  const effectiveGrantMaximum = args.policy.authority?.maxGrantValiditySec
  if (
    effectiveGrantMaximum !== undefined &&
    leaf.validUntil - leaf.validAfter > effectiveGrantMaximum
  ) {
    return { ok: false, reason: "grant_validity_too_long" }
  }
  const requestTimeFailure = runTimeChecks({
    now: args.now,
    skew: args.skew,
    maxValiditySec: args.policy.maxValiditySec,
    created: requestParams.created,
    expires: requestParams.expires
  })
  if (requestTimeFailure) {
    return withMaximumValidity(requestTimeFailure, args.policy, requestParams)
  }
  if (
    requestParams.created < leaf.validAfter - args.skew ||
    requestParams.expires > leaf.validUntil
  ) {
    return { ok: false, reason: "request_outside_grant_window" }
  }
  if (
    requestParams.expires - requestParams.created >
    chain.effectiveMaxRequestValiditySeconds
  ) {
    return { ok: false, reason: "delegation_request_validity_exceeded" }
  }

  try {
    // The request's shared resolution: a policy can memoize its result.
    const policyFailure = delegationPolicy.validateChain?.(resolution)
    if (policyFailure !== undefined) return { ok: false, reason: policyFailure }
  } catch {
    return { ok: false, reason: "signature_verification_unavailable" }
  }

  let requestOrigin: string
  try {
    requestOrigin = normalizeAudienceOrigin(
      sanitizeUrl(args.request.url).origin,
      delegationPolicy
    )
  } catch {
    return { ok: false, reason: "audience_mismatch" }
  }
  if (!chain.effectiveAudiences.includes(requestOrigin)) {
    return { ok: false, reason: "audience_mismatch" }
  }
  if (args.policy.authority?.audience !== undefined) {
    let requiredAudience: string
    try {
      requiredAudience = normalizeAudienceOrigin(
        args.policy.authority.audience,
        delegationPolicy
      )
    } catch {
      return {
        ok: false,
        reason: "signature_verification_unavailable",
        detail: "Verification policy contains an invalid authority audience."
      }
    }
    if (!chain.effectiveAudiences.includes(requiredAudience)) {
      return { ok: false, reason: "audience_mismatch" }
    }
  }
  if (
    !includesComponent(
      args.candidate.candidate.components,
      DELEGATION_COMPONENT
    )
  ) {
    return { ok: false, reason: "delegation_not_covered" }
  }
  for (const component of chain.effectiveRequiredComponents) {
    if (!isSupportedDelegationComponent(component)) {
      return { ok: false, reason: "delegation_components_unsupported" }
    }
    if (!includesComponent(args.candidate.candidate.components, component)) {
      return { ok: false, reason: "delegation_components_uncovered" }
    }
  }
  // A verifier without scope processing refuses only tokens it would be
  // asked to honor: those granted at this request's origin.
  if (
    delegationPolicy.scopesSupported === false &&
    chain.chain.links.some(
      ({ grant }) =>
        (getAudienceScopes(grant.audienceScopes, requestOrigin)?.length ?? 0) >
        0
    )
  ) {
    return { ok: false, reason: "unsupported_scopes" }
  }
  const built = buildAttempts([args.candidate], {
    ...args.shape,
    requestBoundExtras: args.requestBoundExtras,
    requestBoundRequired: args.requestBoundRequired,
    requiredWhenPresent: args.requiredWhenPresent,
    classBoundPolicies: args.classBoundPolicies
  })
  const attempt = built.attempts[0]
  if (!attempt) return { ok: false, reason: "insufficient_coverage" }
  const common = await validateRequestCandidate({
    ...args,
    attempt,
    allowReplayable: acceptsReplayable(args.policy)
  })
  if ("failure" in common) return common.failure

  const leafProof = await verifyDelegateRequestProof({
    args,
    leaf,
    signature: common.signature,
    signatureBase: common.signatureBase
  })
  if (leafProof === "unavailable") {
    return { ok: false, reason: "signature_verification_unavailable" }
  }
  if (!leafProof) return { ok: false, reason: "bad_signature" }

  for (let index = chain.chain.links.length - 1; index >= 0; index -= 1) {
    const link = chain.chain.links[index]
    const digest = chain.grantDigests[index]
    const proofMessage = proofMessages[index]
    if (
      link === undefined ||
      digest === undefined ||
      proofMessage === undefined
    ) {
      return { ok: false, reason: "bad_delegation_field" }
    }
    const proof = await verifyGrantProof({
      link,
      parent: chain.chain.links[index - 1],
      digest,
      proofMessage,
      verifyDigest: args.verifyDigest,
      now: args.now,
      cache: delegationPolicy.grantCache,
      cacheTtl: delegationPolicy.grantCacheTtlSec,
      accountVerificationBudget: args.accountVerificationBudget
    })
    if (proof === "unavailable") {
      return { ok: false, reason: "grant_verification_unavailable" }
    }
    if (!proof) return { ok: false, reason: "bad_grant_signature" }
  }
  let statuses: Awaited<ReturnType<typeof delegationPolicy.verifyStatuses>>
  try {
    statuses = await delegationPolicy.verifyStatuses(
      chain.chain.links.map((link, index) => {
        const revocation = chain.revocations[index]
        if (revocation === undefined)
          throw new Error("Missing grant revocation context.")
        return { link, request: args.request, ...revocation }
      })
    )
  } catch {
    return { ok: false, reason: "revocation_unavailable" }
  }
  if (statuses.length !== chain.chain.links.length) {
    return { ok: false, reason: "revocation_unavailable" }
  }
  for (const status of statuses) {
    if (status === "unavailable") {
      return { ok: false, reason: "revocation_unavailable" }
    }
    if (status === "revoked") {
      return { ok: false, reason: "authorization_revoked" }
    }
    if (status === "epoch-mismatch") {
      return { ok: false, reason: "authorization_epoch_mismatch" }
    }
    if (status !== "valid") {
      return { ok: false, reason: "revocation_unavailable" }
    }
  }

  // Tokens apply only at their own Audience: compare with the request origin's.
  const grantedScopes =
    getAudienceScopes(chain.effectiveAudienceScopes, requestOrigin) ?? []
  if (
    args.policy.authority?.scopes?.some(
      (scope) => !grantedScopes.includes(scope)
    )
  ) {
    return { ok: false, reason: "insufficient_scope" }
  }
  const invalidationFailure = await validateReplayableInvalidation(
    args.policy,
    args.candidate.candidate,
    common.signatureBase
  )
  if (invalidationFailure) return invalidationFailure
  const nonceFailure = await consumeNonce(common.noncePlan)
  if (nonceFailure) return nonceFailure

  const principal = parseKeyId(root.issuer)
  if (principal === null) return { ok: false, reason: "bad_delegation_field" }
  return {
    ok: true,
    principal,
    signer: leafKey ?? { keyid: requestParams.keyid },
    delegated: true,
    label: args.candidate.candidate.label,
    components: args.candidate.candidate.components,
    params: args.candidate.candidate.params,
    binding: attempt.kind,
    replay: common.replayable ? "replayable" : "non-replayable",
    delegationIds: chain.chain.links.map(({ grant }) => grant.id)
  }
}

async function verifyDelegateRequestProof({
  args,
  leaf,
  signature,
  signatureBase
}: {
  args: CommonCandidateArgs
  leaf: DelegationLink["grant"]
  signature: `0x${string}`
  signatureBase: Uint8Array
}): Promise<boolean | "unavailable"> {
  if (!isEthereumDelegateProfile(leaf.delegateProfile)) {
    return verifyRegisteredDelegateSignature(
      leaf.delegateProfile,
      leaf.delegate,
      hexToBytes(signature),
      signatureBase
    )
  }
  const key = args.candidate.key
  if (key === null) return false
  if (leaf.delegateProfile === "erc8128-eoa") {
    // The issuer grants this key local ECDSA authority independently of code.
    return verifyCanonicalEoaSignature({
      address: key.address,
      message: signatureBase,
      signature
    })
  }
  return verifyAccountSignature(args, {
    key,
    mode: args.candidate.candidate.params.mode,
    signature,
    signatureBase
  })
}

type CommonCandidateArgs = {
  request: Request
  bodyBytes: Uint8Array
  shape: RequestShape
  requestBoundExtras: ReturnType<typeof normalizeComponentsList>
  requestBoundRequired: ReturnType<typeof requiredRequestBoundComponents>
  classBoundPolicies: ReturnType<typeof normalizeClassBoundPolicies>
  maximumChainDepth: number
  resolveDelegation: (
    fieldValue: string,
    audiencePolicy: DelegationAudiencePolicy
  ) => DelegationOutcome
  candidate: VerifyCandidate<ParsedKeyId | null>
  verifyMessage: VerifyMessageFn
  verifyDigest: VerifyDigestFn | undefined
  nonceStore: VerifyRequestArgs["nonceStore"]
  policy: NonNullable<VerifyRequestArgs["policy"]>
  now: number
  skew: number
  accountVerificationBudget: AccountVerificationBudget
  requiredWhenPresent: ComponentIdentifier[]
}

/** Universal Account verification; `mode="eoa"` lets a locally recovering signature skip RPC. */
async function verifyAccountSignature(
  args: CommonCandidateArgs,
  input: {
    key: ParsedKeyId
    mode: "eoa" | undefined
    signature: `0x${string}`
    signatureBase: Uint8Array
  }
): Promise<boolean | "unavailable"> {
  if (
    input.mode === "eoa" &&
    verifyCanonicalEoaSignature({
      address: input.key.address,
      message: input.signatureBase,
      signature: input.signature
    })
  )
    return true
  return callMessageVerifier(
    args.verifyMessage,
    {
      address: input.key.address,
      chainId: input.key.chainId,
      message: { raw: bytesToHex(input.signatureBase) },
      signature: input.signature
    },
    args.accountVerificationBudget
  )
}

async function validateRequestCandidate(
  args: CommonCandidateArgs & {
    attempt: Attempt<ParsedKeyId | null>
    allowReplayable: boolean
  }
): Promise<
  | {
      signatureBase: Uint8Array
      signature: `0x${string}`
      noncePlan: NoncePlan
      replayable: boolean
    }
  | { failure: Failure }
> {
  const candidate = args.attempt.candidate.candidate
  const timeFailure = runTimeChecks({
    now: args.now,
    skew: args.skew,
    maxValiditySec: args.policy.maxValiditySec,
    created: candidate.params.created,
    expires: candidate.params.expires
  })
  if (timeFailure) {
    return {
      failure: withMaximumValidity(timeFailure, args.policy, candidate.params)
    }
  }
  const { failure, plan } = runNonceChecks({
    allowReplayable: args.allowReplayable,
    acceptNonReplayable: args.policy.nonce !== "unsupported",
    params: candidate.params,
    now: args.now,
    nonceStore: args.nonceStore,
    nonceKey: args.policy.nonceKey,
    maxNonceWindowSec: args.policy.maxNonceWindowSec,
    clockSkewSec: args.skew
  })
  if (failure) {
    return {
      failure: withMaximumValidity(failure, args.policy, candidate.params)
    }
  }
  // A verifier without early invalidation accepts a Replayable signature
  // only while expiration alone invalidates it (ERC-8128 §5.2).
  if (
    candidate.params.nonce === undefined &&
    requiresReplayableInvalidation(candidate.params) &&
    args.policy.replayableNotBefore === undefined &&
    args.policy.replayableInvalidated === undefined
  ) {
    return {
      failure: withMaximumValidity(
        { ok: false, reason: "request_validity_too_long" },
        args.policy,
        candidate.params
      )
    }
  }
  if (
    args.bodyBytes.length > 0 &&
    !args.request.headers.has("content-digest")
  ) {
    return { failure: { ok: false, reason: "content_digest_required" } }
  }
  if (
    args.policy.contentDigest === "required" &&
    !args.request.headers.has("content-digest")
  ) {
    return { failure: { ok: false, reason: "content_digest_required" } }
  }
  if (
    args.request.headers.has("content-digest") &&
    !(await verifyContentDigest(args.request, args.bodyBytes))
  ) {
    return { failure: { ok: false, reason: "bad_content_digest" } }
  }
  if (candidate.sigB64 === undefined) {
    return { failure: { ok: false, reason: "signature_input_invalid" } }
  }
  const signatureBytes = base64Decode(candidate.sigB64)
  if (!signatureBytes?.length) {
    return { failure: { ok: false, reason: "bad_signature" } }
  }
  let signatureBase: Uint8Array
  try {
    signatureBase = createSignatureBaseMinimal({
      request: args.request,
      components: candidate.components,
      signatureParamsValue: candidate.signatureParamsValue
    })
  } catch {
    return { failure: { ok: false, reason: "bad_signature" } }
  }
  return {
    signatureBase,
    signature: bytesToHex(signatureBytes),
    noncePlan: plan,
    replayable: candidate.params.nonce === undefined
  }
}

async function verifyGrantProof(args: {
  link: DelegationLink
  parent: DelegationLink | undefined
  /** The grant digest `D` and its signing input `B` from chain resolution. */
  digest: Hex
  proofMessage: Uint8Array
  verifyDigest: VerifyDigestFn | undefined
  now: number
  cache: NonNullable<
    NonNullable<VerifyRequestArgs["policy"]>["delegation"]
  >["grantCache"]
  cacheTtl: number | undefined
  accountVerificationBudget: AccountVerificationBudget
}): Promise<boolean | "unavailable"> {
  const { digest } = args
  const cacheKey = `${digest}\u0000${args.link.signature}`
  if (args.cacheTtl !== 0) {
    try {
      if ((await args.cache?.get(cacheKey)) === true) return true
    } catch {
      // A proof cache is only an optimization.
    }
  }
  const parent = args.parent?.grant
  let proof: boolean | "unavailable"
  // A root or `erc8128` issuer's result reflects its code and state.
  let accountResult = false
  if (
    parent !== undefined &&
    !isEthereumDelegateProfile(parent.delegateProfile)
  ) {
    proof = await verifyRegisteredDelegateSignature(
      parent.delegateProfile,
      parent.delegate,
      hexToBytes(args.link.signature),
      args.proofMessage
    )
  } else {
    const issuer = parseKeyId(args.link.grant.issuer)
    if (issuer === null) return false
    if (parent?.delegateProfile === "erc8128-eoa") {
      proof = verifyCanonicalEoaDigestSignature({
        address: issuer.address,
        digest,
        signature: args.link.signature
      })
    } else {
      if (args.verifyDigest === undefined) return "unavailable"
      accountResult = true
      proof = await callDigestVerifier(
        args.verifyDigest,
        {
          address: issuer.address,
          chainId: issuer.chainId,
          digest,
          signature: args.link.signature
        },
        args.accountVerificationBudget
      )
    }
  }
  if (proof !== true) return proof
  if (args.cache === undefined || args.cacheTtl === 0) return true
  // ERC-8395 §4.2: a local proof holds until the grant ends; an account's
  // result is reused for at most the TTL.
  const remaining = Math.max(1, args.link.grant.validUntil - args.now)
  const ttl = accountResult
    ? Math.min(args.cacheTtl ?? DEFAULT_GRANT_CACHE_TTL_SEC, remaining)
    : remaining
  try {
    await args.cache.set(cacheKey, args.now + ttl)
  } catch {
    // A failed cache write does not affect the verified proof.
  }
  return true
}

function validateGrantTime(args: {
  link: DelegationLink
  now: number
  skew: number
  maximum: number | undefined
}): Failure | null {
  const { validAfter, validUntil } = args.link.grant
  if (args.now < validAfter - args.skew) {
    return { ok: false, reason: "grant_not_yet_valid" }
  }
  if (args.now > validUntil + args.skew) {
    return { ok: false, reason: "grant_expired" }
  }
  if (args.maximum !== undefined && validUntil - validAfter > args.maximum) {
    return { ok: false, reason: "grant_validity_too_long" }
  }
  return null
}

function isSupportedDelegationComponent(
  component: ComponentIdentifier
): boolean {
  if (component.params?.req || component.params?.tr || component.params?.name) {
    return false
  }
  if (!component.name.startsWith("@")) return true
  return ["@scheme", "@authority", "@method", "@path", "@query"].includes(
    component.name
  )
}

async function callMessageVerifier(
  verify: VerifyMessageFn,
  input: Parameters<VerifyMessageFn>[0],
  budget: AccountVerificationBudget
): Promise<boolean | "unavailable"> {
  if (budget.remaining <= 0) return "unavailable"
  budget.remaining -= 1
  try {
    return await verify(input)
  } catch (error) {
    return error instanceof VerificationUnavailableError ? "unavailable" : false
  }
}

async function callDigestVerifier(
  verify: VerifyDigestFn,
  input: Parameters<VerifyDigestFn>[0],
  budget: AccountVerificationBudget
): Promise<boolean | "unavailable"> {
  if (budget.remaining <= 0) return "unavailable"
  budget.remaining -= 1
  try {
    return await verify(input)
  } catch (error) {
    return error instanceof VerificationUnavailableError ? "unavailable" : false
  }
}

async function validateReplayableInvalidation(
  policy: NonNullable<VerifyRequestArgs["policy"]>,
  candidate: SelectedSignature,
  signatureBase: Uint8Array
): Promise<Failure | null> {
  if (candidate.params.nonce !== undefined) return null
  // Valid for at most 60 seconds: invalidated by expiration alone, so no
  // invalidation state is read (ERC-8128 §5.2).
  if (!requiresReplayableInvalidation(candidate.params)) return null
  if (!policy.replayableNotBefore && !policy.replayableInvalidated) {
    return withMaximumValidity(
      { ok: false, reason: "request_validity_too_long" },
      policy,
      candidate.params
    )
  }
  let notBefore: number | null | undefined
  let invalidated: boolean | undefined
  try {
    ;[notBefore, invalidated] = await Promise.all([
      policy.replayableNotBefore?.(candidate.params.keyid),
      policy.replayableInvalidated?.({
        keyid: candidate.params.keyid,
        messageHash: getMessageHash(signatureBase)
      })
    ])
  } catch {
    return { ok: false, reason: "signature_verification_unavailable" }
  }
  // State that does not read as a timestamp or a Boolean fails closed.
  if (
    (notBefore !== null &&
      notBefore !== undefined &&
      !finiteNonNegativeNumber(notBefore)) ||
    (policy.replayableInvalidated !== undefined &&
      typeof invalidated !== "boolean")
  ) {
    return { ok: false, reason: "signature_verification_unavailable" }
  }
  return (typeof notBefore === "number" &&
    candidate.params.created < notBefore) ||
    invalidated === true
    ? { ok: false, reason: "signature_invalidated" }
    : null
}

/**
 * A `request_validity_too_long` failure with the longest window the route
 * accepts for the rejected signature's replay posture, which the challenge
 * states as `max_validity_sec` (ERC-8128 §6).
 */
function withMaximumValidity(
  failure: Failure,
  policy: NonNullable<VerifyRequestArgs["policy"]>,
  params: { nonce?: string }
): Failure {
  if (failure.reason !== "request_validity_too_long") return failure
  const route =
    typeof policy.maxValiditySec === "number" &&
    Number.isFinite(policy.maxValiditySec)
      ? policy.maxValiditySec
      : DEFAULT_MAX_VALIDITY_SEC
  const maxValiditySec =
    params.nonce !== undefined
      ? Math.min(route, policy.maxNonceWindowSec ?? Number.POSITIVE_INFINITY)
      : policy.replayableNotBefore === undefined &&
          policy.replayableInvalidated === undefined
        ? Math.min(route, SHORT_REPLAYABLE_MAX_VALIDITY_SEC)
        : route
  return { ...failure, maxValiditySec }
}

async function consumeNonce(plan: NoncePlan): Promise<Failure | null> {
  if (!plan.replayKey || !plan.replayStore) return null
  try {
    return (await plan.replayStore.consume(
      plan.replayKey,
      plan.replayTtlSeconds
    ))
      ? null
      : { ok: false, reason: "nonce_reused" }
  } catch {
    return { ok: false, reason: "signature_verification_unavailable" }
  }
}

function positiveInteger(value: number | undefined, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0
    ? Math.floor(value)
    : fallback
}

function finiteNonNegativeNumber(value: number | undefined): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
}

// A route enforces any maximum suited to it (ERC-8128 §3.3.2).
const validityLimit = (value: number | undefined) =>
  value === undefined || (Number.isFinite(value) && value > 0)

function hasValidOptionalPolicyLimits(
  policy: NonNullable<VerifyRequestArgs["policy"]>
): boolean {
  return (
    validityLimit(policy.maxValiditySec) &&
    validityLimit(policy.maxNonceWindowSec) &&
    (policy.nonce === undefined ||
      policy.nonce === "required" ||
      policy.nonce === "optional" ||
      policy.nonce === "unsupported") &&
    (policy.delegation?.maxGrantValiditySec === undefined ||
      finiteNonNegativeNumber(policy.delegation.maxGrantValiditySec)) &&
    (policy.delegation?.grantCacheTtlSec === undefined ||
      finiteNonNegativeNumber(policy.delegation.grantCacheTtlSec)) &&
    (policy.delegation?.maxChainDepth === undefined ||
      (Number.isSafeInteger(policy.delegation.maxChainDepth) &&
        policy.delegation.maxChainDepth > 0 &&
        policy.delegation.maxChainDepth <= MAX_DELEGATION_CHAIN_DEPTH)) &&
    (policy.supportedChains === undefined ||
      (policy.supportedChains.length > 0 &&
        policy.supportedChains.every(
          (chainId) => Number.isSafeInteger(chainId) && chainId > 0
        ))) &&
    (policy.authority?.maxGrantValiditySec === undefined ||
      (Number.isSafeInteger(policy.authority.maxGrantValiditySec) &&
        policy.authority.maxGrantValiditySec > 0)) &&
    (policy.maxDelegationDepth === undefined ||
      (Number.isSafeInteger(policy.maxDelegationDepth) &&
        policy.maxDelegationDepth > 0))
  )
}

/** Classify a delegation field's parse or resolution failure before cryptography. */
function resolveRequestDelegation(
  fieldValue: string,
  audiencePolicy: DelegationAudiencePolicy,
  maximumChainDepth: number
): DelegationOutcome {
  try {
    return resolveDelegationField(fieldValue, audiencePolicy, maximumChainDepth)
  } catch (error) {
    const code = error instanceof Erc8128Error ? error.code : undefined
    return {
      failure: {
        ok: false,
        reason:
          code === "DELEGATION_TOO_LARGE"
            ? "delegation_too_large"
            : code === "UNSUPPORTED_DELEGATE_PROFILE"
              ? "unsupported_delegate_profile"
              : code === "DELEGATION_CHAIN_TOO_LONG"
                ? "delegation_chain_too_long"
                : code === "DELEGATION_CHAIN_DISCONTINUOUS"
                  ? "delegation_chain_discontinuous"
                  : code === "DELEGATION_ATTENUATION_VIOLATION"
                    ? "delegation_attenuation_violation"
                    : "bad_delegation_field"
      }
    }
  }
}

function isUnavailableFailure(failure: Failure): boolean {
  return (
    failure.reason === "signature_verification_unavailable" ||
    failure.reason === "grant_verification_unavailable" ||
    failure.reason === "revocation_unavailable"
  )
}

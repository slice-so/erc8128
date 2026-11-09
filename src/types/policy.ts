import type { CoveredComponent } from "./core"
import type { DelegationPolicy } from "./delegation"
import type {
  BindingMode,
  ContentDigestMode,
  ReplayMode,
  SignOptions
} from "./signing"

export type RoutePolicy = {
  /** Restrict this policy to specific HTTP methods. If omitted, it applies to all methods. */
  methods?: string[]

  /**
   * Allow replayable (nonce-less) signatures (default false). One valid for at
   * most 60 seconds is invalidated by expiration alone; a longer one needs
   * `replayableNotBefore` or `replayableInvalidated`, and is otherwise
   * refused with `request_validity_too_long` (ERC-8128 §5.2).
   */
  replayable?: boolean

  /** Extra components required on every accepted signature. Include all components whose alteration changes authorization or operation interpretation. */
  additionalRequestBoundComponents?: CoveredComponent[]

  /**
   * The route's Content-Digest rule, as discovery's `content_digest`
   * states it: `"required"` on every request, bodiless ones included;
   * `"request-body"` (the baseline) whenever the request has content.
   */
  contentDigest?: "required" | "request-body"

  /** Require these request-header components to be covered whenever their fields are present. */
  requiredCoveredHeadersWhenPresent?: CoveredComponent[]

  /**
   * The component sets a class-bound signature may cover, each with
   * `@authority` added (`[["@authority"]]` admits the minimal one). Omitted
   * or `[]`, the route takes request-bound signatures only.
   */
  classBoundPolicies?: CoveredComponent[][]

  /**
   * Maximum accepted request-signature validity for this route: at least 60
   * seconds, which every route must accept (ERC-8128 §3.3.2).
   */
  maxValiditySec?: number

  /** Chains accepted by this route. */
  supportedChains?: number[]

  /** Maximum delegation links accepted for this route. */
  maxDelegationDepth?: number

  /**
   * Authority a delegated request must carry: the tokens its grant holds at
   * the request's origin, advertised in challenges. Direct principals
   * remain valid.
   */
  authority?: {
    audience?: string
    scopes?: string[]
    maxGrantValiditySec?: number
  }
}

/**
 * Keyed and matched as `DiscoveryRoutePolicyConfig`: exact, `{name}` template,
 * `/*` prefix, then `default`. Keys are not validated here; a malformed
 * template never matches, and of identical template shapes the first wins.
 */
export type RoutePolicyConfig = {
  [route: string]: RoutePolicy | RoutePolicy[] | undefined
  default?: RoutePolicy
}

export type VerifyPolicy = Omit<RoutePolicy, "methods"> & {
  /**
   * Refuses delegated signatures (`unsupported_delegation`), leaving the
   * principal's own. Default `false`: wherever a delegated signature is
   * accepted, the principal's own is too, as ERC-8395 requires.
   */
  disableDelegatedSignatures?: boolean
  /** Explicit base-profile account verification policy. */
  delegation?: DelegationPolicy

  /**
   * Optional replayable invalidation policy.
   * When set and a replayable signature is valid for more than 60 seconds,
   * requests with created < notBefore are rejected. Shorter replayable
   * signatures never consult it (ERC-8128 §5.2).
   * Return null/undefined to indicate "no cutoff".
   */
  replayableNotBefore?: (
    keyid: string
  ) => number | null | undefined | Promise<number | null | undefined>

  /**
   * Optional invalidation policy keyed by the signer and signature base,
   * consulted for replayable signatures valid for more than 60 seconds.
   * Fingerprint the base rather than signature bytes, which may vary for the same proof.
   * Return true to mark the signature as invalidated. Non-boolean results fail closed.
   */
  replayableInvalidated?: (args: {
    keyid: string
    signatureBase: Uint8Array
  }) => boolean | Promise<boolean>

  /** Maximum number of request-signature candidates to verify (default 8). */
  maxSignatureVerifications?: number

  /**
   * Maximum Universal Account classification/proof calls per candidate
   * (default 2 plus the candidate's own delegation-chain depth).
   */
  maxAccountVerificationCalls?: number

  /** Time policy */
  now?: () => number // unix seconds; default unixNow()
  clockSkewSec?: number // default 30; allow +/- drift when checking created/expires
  maxValiditySec?: number // library default 300, at least 60; route cap for expires - created
  maxNonceWindowSec?: number // optional cap, at least 60, for non-replayable request validity

  /**
   * Customize the replay-store key derived from the signed `keyid` and `nonce`.
   * The result must depend only on covered signature material, and every
   * verifier backend must share one logical nonce namespace.
   */
  nonceKey?: (keyid: string, nonce: string) => string
}

export type ClassBoundPolicy = CoveredComponent[]

/**
 * Immutable signing constraints imposed by an authorization grant.
 *
 * Client and request preferences are resolved inside this boundary and can
 * only tighten it.
 */
export type AuthorizationPolicy = {
  binding: BindingMode
  components: readonly CoveredComponent[]
  preferReplayable: boolean
  ttlSeconds: number
}

export type ResolveAuthorizedPostureParameters = {
  authorizationPolicy: AuthorizationPolicy
  /**
   * Whether the destination offers early invalidation. Without it, a
   * replayable posture is capped at a 60-second validity window.
   */
  invalidationAvailable?: boolean
  preferReplayable?: boolean
  remainingAuthorizationSeconds?: number
  requestOptions?: SignOptions
  routeMaxValiditySeconds?: number
  routePolicy?: RoutePolicy
}

export type ResolvedAuthorizedPosture = {
  binding: BindingMode
  components: CoveredComponent[]
  contentDigest: ContentDigestMode
  replay: ReplayMode
  ttlSeconds: number
}

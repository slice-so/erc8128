import type {
  CoveredComponent,
  DiscoveryDocument,
  ReplayMode,
  ResolvedPosture,
  SignOptions
} from "../types"
import { discoveryRoutePolicyToRoutePolicy } from "./discoveryDocument"
import {
  componentIdentifierEquals,
  normalizeComponentIdentifier
} from "./engine/componentIdentifier"
import { matchRoutePolicy } from "./matchRoutePolicy"
import {
  acceptsReplayable,
  SHORT_REPLAYABLE_MAX_VALIDITY_SEC
} from "./replayable"
import { resolveContentDigestMode } from "./resolveContentDigest"

/**
 * Resolve the signing posture for a given request based on client preferences
 * and the server's per-route policy.
 *
 * @param method        HTTP method (e.g. "GET", "POST")
 * @param pathname      URL pathname (e.g. "/api/auth/session")
 * @param serverConfig  Server configuration from `/.well-known/erc8128`
 * @param mergedOptions Merged options from the signer client, priority to the per request options
 */
export function resolvePosture(
  method: string,
  pathname: string,
  serverConfig: DiscoveryDocument | null | undefined,
  mergedOptions: SignOptions,
  requestedReplay: ReplayMode
): ResolvedPosture {
  const defaultTtlSeconds = positiveInteger(mergedOptions.ttlSeconds) ?? 60
  const documentMaximumTtlSeconds =
    positiveInteger(serverConfig?.max_validity_sec) ?? Number.POSITIVE_INFINITY
  if (!serverConfig) {
    return {
      binding: mergedOptions.binding,
      replay: requestedReplay,
      components: mergedOptions.components,
      contentDigest: mergedOptions.contentDigest,
      defaultTtlSeconds,
      maximumTtlSeconds: documentMaximumTtlSeconds
    }
  }

  // Route-aware resolution. The matcher already handles path keys,
  // method-specific entries, glob paths, and default fallback.
  const routePolicy = discoveryRoutePolicyToRoutePolicy(
    matchRoutePolicy(method, pathname, serverConfig.route_policies)
  )
  // Route can restrict replay even if client wants it
  const replayable =
    requestedReplay === "replayable" && acceptsReplayable(routePolicy)
  // Without early invalidation, a verifier accepts a Replayable signature
  // only within the window expiration alone invalidates (ERC-8128 §5.2).
  const maximumTtlSeconds = Math.min(
    documentMaximumTtlSeconds,
    positiveInteger(routePolicy?.maxValiditySec) ?? Number.POSITIVE_INFINITY,
    replayable && serverConfig.invalidation_endpoint === undefined
      ? SHORT_REPLAYABLE_MAX_VALIDITY_SEC
      : Number.POSITIVE_INFINITY
  )

  const useClassBound =
    mergedOptions.binding === "class-bound" &&
    routePolicy != null &&
    routePolicy.classBoundPolicies !== undefined &&
    routePolicy.classBoundPolicies.length > 0

  // Class-bound is independent of replayability — it means only selected components are signed
  if (useClassBound) {
    const merged = mergeComponentGroups(
      mergeComponents(
        mergedOptions.components ?? [],
        routePolicy?.classBoundPolicies
      ),
      routePolicy?.additionalRequestBoundComponents ?? []
    )

    return {
      binding: "class-bound",
      replay: replayable ? "replayable" : "non-replayable",
      components: merged,
      contentDigest: resolveContentDigestMode(
        mergedOptions.contentDigest,
        routePolicy?.contentDigest
      ),
      defaultTtlSeconds,
      maximumTtlSeconds
    }
  }

  // For request-bound, merge additionalRequestBoundComponents from route
  const additionalComponents = routePolicy?.additionalRequestBoundComponents
  const components = additionalComponents
    ? mergeComponentGroups(mergedOptions.components ?? [], additionalComponents)
    : mergedOptions.components

  return {
    binding: "request-bound",
    replay: replayable ? "replayable" : "non-replayable",
    components: components?.length ? components : undefined,
    contentDigest: resolveContentDigestMode(
      mergedOptions.contentDigest,
      routePolicy?.contentDigest
    ),
    defaultTtlSeconds,
    maximumTtlSeconds
  }
}

function positiveInteger(value: number | undefined): number | undefined {
  return Number.isSafeInteger(value) && (value ?? 0) > 0 ? value : undefined
}

/**
 * Merge the client's minimum components with the route's classBoundPolicies.
 *
 * Of several policies, the one requiring the fewest extra components beyond
 * what the client already provides is merged; with none (`undefined` or
 * `[]`) the route takes no class-bound signature.
 */
function mergeComponents(
  clientComponents: CoveredComponent[],
  policies: CoveredComponent[][] | undefined
): CoveredComponent[] {
  if (policies === undefined || policies.length === 0) {
    return clientComponents
  }

  // Pick the policy requiring the fewest extra components beyond clientComponents
  let bestPolicy = policies[0]
  let bestExtra = Infinity

  for (const policy of policies) {
    const extra = policy.filter(
      (component) =>
        !clientComponents.some((candidate) =>
          componentIdentifierEquals(candidate, component)
        )
    ).length
    if (extra < bestExtra) {
      bestExtra = extra
      bestPolicy = policy
    }
  }

  // Union: best policy + client components
  return mergeComponentGroups(bestPolicy ?? [], clientComponents)
}

function mergeComponentGroups(
  ...groups: readonly CoveredComponent[][]
): CoveredComponent[] {
  const result: CoveredComponent[] = []
  for (const group of groups) {
    for (const component of group) {
      const normalized = normalizeComponentIdentifier(component)
      if (
        !result.some((candidate) =>
          componentIdentifierEquals(candidate, normalized)
        )
      )
        result.push(normalized)
    }
  }
  return result
}

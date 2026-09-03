import type {
  DiscoveryRoutePolicy,
  DiscoveryRoutePolicyConfig,
  RoutePolicy,
  RoutePolicyConfig
} from "../types"

type Candidate = RoutePolicy | DiscoveryRoutePolicy
type CandidateConfig = RoutePolicyConfig | DiscoveryRoutePolicyConfig

export function matchRoutePolicy(
  method: string,
  pathname: string,
  policies: RoutePolicyConfig | undefined
): RoutePolicy | undefined
export function matchRoutePolicy(
  method: string,
  pathname: string,
  policies: DiscoveryRoutePolicyConfig | undefined
): DiscoveryRoutePolicy | undefined
export function matchRoutePolicy(
  method: string,
  pathname: string,
  policies: CandidateConfig | undefined
): Candidate | undefined {
  if (policies === undefined) return undefined
  if (pathname in policies) {
    return selectRoutePolicy(method, policies[pathname])
  }
  let best: {
    candidate: Candidate | Candidate[]
    prefixLength: number
  } | null = null
  for (const [key, candidate] of Object.entries(policies)) {
    if (key === "default" || !key.endsWith("/*") || candidate === undefined) {
      continue
    }
    const prefix = key.slice(0, -1)
    if (
      pathname.startsWith(prefix) &&
      (best === null || prefix.length > best.prefixLength)
    ) {
      best = { candidate, prefixLength: prefix.length }
    }
  }
  return selectRoutePolicy(method, best?.candidate ?? policies.default)
}

const selectRoutePolicy = (
  method: string,
  candidate: Candidate | Candidate[] | undefined
): Candidate | undefined => {
  if (candidate === undefined) return undefined
  const policies = Array.isArray(candidate) ? candidate : [candidate]
  let fallback: Candidate | undefined
  for (const policy of policies) {
    if (policy.methods === undefined || policy.methods.length === 0) {
      fallback ??= policy
    } else if (policy.methods.includes(method)) {
      return policy
    }
  }
  return fallback
}

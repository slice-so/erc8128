import type {
  DiscoveryRoutePolicy,
  DiscoveryRoutePolicyConfig,
  RoutePolicy,
  RoutePolicyConfig
} from "../types"

type Candidate = RoutePolicy | DiscoveryRoutePolicy
type CandidateConfig = RoutePolicyConfig | DiscoveryRoutePolicyConfig

/** A template's segments, with `null` for each `{name}` parameter. */
type RouteTemplate = readonly (string | null)[]

const routeParameterPattern = /^\{([A-Za-z0-9_]{1,64})\}$/

/**
 * Compile a `{name}` route template. `null` for a key without a parameter,
 * one with `*`, a malformed segment, or a repeated name.
 */
export const parseRouteTemplate = (key: string): RouteTemplate | null => {
  if (!key.startsWith("/") || key.includes("*")) return null
  const names = new Set<string>()
  const segments: (string | null)[] = []
  for (const segment of key.split("/")) {
    if (!segment.includes("{") && !segment.includes("}")) {
      segments.push(segment)
      continue
    }
    const name = routeParameterPattern.exec(segment)?.[1]
    if (name === undefined || names.has(name)) return null
    names.add(name)
    segments.push(null)
  }
  return names.size === 0 ? null : segments
}

const matchesTemplate = (template: RouteTemplate, segments: string[]) =>
  template.length === segments.length &&
  template.every((literal, index) =>
    literal === null ? segments[index] !== "" : literal === segments[index]
  )

const literalCount = (template: RouteTemplate) =>
  template.filter((segment) => segment !== null).length

/** Both templates match the same pathname, so they have the same length. */
const outranks = (template: RouteTemplate, other: RouteTemplate) => {
  const difference = literalCount(template) - literalCount(other)
  if (difference !== 0) return difference > 0
  const index = template.findIndex(
    (segment, position) => (segment === null) !== (other[position] === null)
  )
  return index !== -1 && template[index] !== null
}

/**
 * Select the policy for a request. The exact key wins, then the matching
 * `{name}` template with the most literal segments (on a tie, the leftmost
 * literal: `/a/{id}` before `/{id}/b`; identical shapes, first key), then the
 * longest `/*` prefix, then `default`. A key that wins but has no policy for
 * the method gives none; lower tiers are not consulted.
 */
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
  if (Object.hasOwn(policies, pathname)) {
    return selectRoutePolicy(method, policies[pathname])
  }
  const segments = pathname.split("/")
  let template: {
    candidate: Candidate | Candidate[]
    segments: RouteTemplate
  } | null = null
  for (const [key, candidate] of Object.entries(policies)) {
    if (candidate === undefined || !key.includes("{")) continue
    const parsed = parseRouteTemplate(key)
    if (
      parsed !== null &&
      matchesTemplate(parsed, segments) &&
      (template === null || outranks(parsed, template.segments))
    ) {
      template = { candidate, segments: parsed }
    }
  }
  if (template !== null) return selectRoutePolicy(method, template.candidate)
  let best: {
    candidate: Candidate | Candidate[]
    prefixLength: number
  } | null = null
  for (const [key, candidate] of Object.entries(policies)) {
    if (
      key === "default" ||
      !key.endsWith("/*") ||
      /[{}]/.test(key) ||
      candidate === undefined
    ) {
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

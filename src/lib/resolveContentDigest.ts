import type { ContentDigestMode, RoutePolicy } from "../types"

const CONTENT_DIGEST_STRENGTH: Record<ContentDigestMode, number> = {
  off: 0,
  auto: 1,
  recompute: 2,
  require: 2
}

export function resolveContentDigestMode(
  requested: ContentDigestMode | undefined,
  routeMode: RoutePolicy["contentDigest"]
): ContentDigestMode | undefined {
  const required = signingModeForRoutePolicy(routeMode)
  if (requested === undefined) return required
  if (required === undefined) return requested
  return CONTENT_DIGEST_STRENGTH[required] >= CONTENT_DIGEST_STRENGTH[requested]
    ? required
    : requested
}

// A route that requires the digest on every request is signed with one
// computed here; otherwise one is added whenever the request has content.
function signingModeForRoutePolicy(
  mode: RoutePolicy["contentDigest"]
): ContentDigestMode | undefined {
  if (mode === "required") return "recompute"
  if (mode === "request-body") return "auto"
  return undefined
}

import type { NoncePolicy, RoutePolicy } from "./policy"

export type DiscoveryResourceMetadata = {
  name: string
  termsUri?: string
  privacyUri?: string
}

export type DelegationDiscovery = {
  max_depth: number
  registry_chains: string[]
}

export type DiscoveryRoutePolicy = {
  methods?: string[]
  max_validity_sec?: number
  required_components?: string[]
  required_components_when_present?: string[]
  /**
   * Whether a signature for the route includes a nonce: `required` (only
   * Non-Replayable signatures are accepted), `optional` (both) or
   * `unsupported` (only Replayable ones).
   */
  nonce?: NoncePolicy
  content_digest?: "request-body" | "required"
  scopes?: string[]
  audience?: string
  max_depth?: number
  max_grant_validity_sec?: number
}

/**
 * Route policies by pathname. A key is exact (`/v1/products`), a template
 * whose `{name}` segments each match one non-empty segment
 * (`/v1/slicers/{id}/orders`; names `[A-Za-z0-9_]{1,64}`, not repeated), a
 * prefix ending in `/*` (no `{name}`), or `default`. A request takes the exact
 * key, then the template with the most literal segments (on a tie, the
 * leftmost literal), then the longest prefix, then `default`. A key that
 * matches but has no policy for the method gives none. Templates of the same
 * shape are refused.
 */
export type DiscoveryRoutePolicyConfig = {
  [route: string]: DiscoveryRoutePolicy | DiscoveryRoutePolicy[] | undefined
  default?: DiscoveryRoutePolicy
}

export type DiscoveryDocumentConfig = {
  invalidationEndpoint?: string
  maxValiditySec?: number
  supportedChains?: readonly number[]
  delegation?: {
    maxDepth: number
    registryChains: readonly number[]
  }
  resource?: DiscoveryResourceMetadata
  scopes?: Readonly<Record<string, string>>
  /** Keyed and matched as {@link DiscoveryRoutePolicyConfig}: exact, `{name}` template, `/*` prefix, then `default`. */
  routePolicy?: {
    [route: string]: RoutePolicy | RoutePolicy[] | false | undefined
    default?: RoutePolicy
  }
}

export type DiscoveryDocument = {
  max_validity_sec?: number
  chains?: string[]
  invalidation_endpoint?: string
  name?: string
  terms_uri?: string
  privacy_uri?: string
  delegation?: DelegationDiscovery
  scopes?: Record<string, string>
  route_policies?: DiscoveryRoutePolicyConfig
}

export type JsonValue =
  | boolean
  | null
  | number
  | string
  | JsonValue[]
  | { readonly [key: string]: JsonValue }

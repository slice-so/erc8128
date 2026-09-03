import type { AccountVerificationPosture } from "./challenge"
import type { RoutePolicy } from "./policy"

export type DiscoveryResourceMetadata = {
  name: string
  logoUri?: string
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
  replay?: "either" | "non-replayable"
  content_digest?: "request-body" | "required"
  account_verification?: AccountVerificationPosture
  permissions?: string[]
  audience?: string
  max_depth?: number
  max_grant_validity_sec?: number
}

export type DiscoveryRoutePolicyConfig = {
  [route: string]: DiscoveryRoutePolicy | DiscoveryRoutePolicy[] | undefined
  default?: DiscoveryRoutePolicy
}

export type DiscoveryDocumentConfig = {
  invalidationEndpoint?: string
  maxValiditySec?: number
  supportedChains?: readonly number[]
  accountVerification?: AccountVerificationPosture
  delegation?: {
    maxDepth: number
    registryChains: readonly number[]
  }
  resource?: DiscoveryResourceMetadata
  permissions?: Readonly<Record<string, string>>
  paymentChallenges?: boolean
  routePolicy?: {
    [route: string]: RoutePolicy | RoutePolicy[] | false | undefined
    default?: RoutePolicy
  }
}

export type DiscoveryDocument = {
  max_validity_sec?: number
  chains?: string[]
  account_verification?: AccountVerificationPosture
  invalidation_endpoint?: string
  name?: string
  logo_uri?: string
  terms_uri?: string
  privacy_uri?: string
  delegation?: DelegationDiscovery
  permissions?: Record<string, string>
  payment_challenges?: boolean
  route_policies?: DiscoveryRoutePolicyConfig
}

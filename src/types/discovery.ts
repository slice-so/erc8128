import type { AccountVerificationPosture } from "./challenge"
import type { PermissionDefinitionMetadata } from "./permissionDefinition"
import type { RoutePolicy, RoutePolicyConfig } from "./policy"

export type DiscoveryResourceMetadata = {
  name: string
  logoUri?: string
  termsUri?: string
  policyUri?: string
}

export type DelegationDiscovery = {
  max_depth: number
  registry_chains: number[]
}

export type DiscoveryDocumentConfig = {
  verificationEndpoint?: string
  invalidationEndpoint?: string
  maxValiditySec?: number
  supportedChains?: readonly number[]
  accountVerification?: AccountVerificationPosture
  delegation?: {
    maxDepth: number
    registryChains: readonly number[]
  }
  resource?: DiscoveryResourceMetadata
  permissions?: Readonly<Record<string, PermissionDefinitionMetadata>>
  paymentChallenges?: boolean
  signatureKeySchemes?: readonly "eip155"[]
  routePolicy?: {
    [route: string]: RoutePolicy | RoutePolicy[] | false | undefined
    default?: RoutePolicy
  }
}

export type DiscoveryDocument = {
  max_validity_sec: number
  supported_chains?: number[]
  account_verification?: AccountVerificationPosture
  delegation?: DelegationDiscovery
  resource?: {
    name: string
    logo_uri?: string
    terms_uri?: string
    policy_uri?: string
  }
  permissions?: Record<string, PermissionDefinitionMetadata>
  payment_challenges?: boolean
  signature_key_schemes?: "eip155"[]
  verification_endpoint?: string
  invalidation_endpoint?: string
  route_policies?: RoutePolicyConfig
}

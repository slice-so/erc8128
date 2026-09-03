import type {
  DiscoveryDocument,
  DiscoveryDocumentConfig,
  PermissionDefinitionMetadata,
  RoutePolicy,
  RoutePolicyConfig
} from "../types"
import {
  isContentDigestMode,
  isCoveredComponent,
  isHttpFieldName
} from "./policyValues"
import { DEFAULT_MAX_VALIDITY_SEC } from "./verifyUtils"

const MAX_DISCOVERY_DOCUMENT_BYTES = 65_536
const MAX_ROUTE_POLICIES = 128
const MAX_POLICIES_PER_ROUTE = 16
const MAX_COMPONENTS_PER_POLICY = 32
const MAX_METHODS_PER_POLICY = 16
const MAX_CHAINS = 32
const MAX_PERMISSIONS = 128

type JsonValue =
  | boolean
  | null
  | number
  | string
  | JsonValue[]
  | { readonly [key: string]: JsonValue }

const isRecord = (
  value: JsonValue
): value is { readonly [key: string]: JsonValue } =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const hasOnlyKeys = (
  record: { readonly [key: string]: JsonValue },
  keys: readonly string[]
) => Object.keys(record).every((key) => keys.includes(key))

const isStringArray = (
  value: JsonValue | undefined,
  maximum = MAX_COMPONENTS_PER_POLICY
): value is string[] =>
  Array.isArray(value) &&
  value.length <= maximum &&
  value.every((entry) => typeof entry === "string" && entry.length <= 2_048)

const isComponentArray = (value: JsonValue | undefined): value is string[] =>
  isStringArray(value) && value.every(isCoveredComponent)

const isHeaderArray = (value: JsonValue | undefined): value is string[] =>
  isStringArray(value) && value.every(isHttpFieldName)

const isClassBoundPolicies = (
  value: JsonValue | undefined
): value is string[] | string[][] =>
  isComponentArray(value) ||
  (Array.isArray(value) &&
    value.length <= MAX_POLICIES_PER_ROUTE &&
    value.every(isComponentArray))

const isPositiveInteger = (value: JsonValue | undefined): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value > 0

const isChainArray = (value: JsonValue | undefined): value is number[] =>
  Array.isArray(value) &&
  value.length > 0 &&
  value.length <= MAX_CHAINS &&
  value.every(isPositiveInteger) &&
  new Set(value).size === value.length

const isPermissionArray = (value: JsonValue | undefined): value is string[] =>
  isStringArray(value) &&
  value.length > 0 &&
  value.every((permission) => /^[\x21-\x7e]{1,256}$/.test(permission)) &&
  new Set(value).size === value.length

const isSecureOrigin = (value: string) => {
  try {
    const url = new URL(value)
    const local =
      url.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
    return (
      url.origin === value &&
      (url.protocol === "https:" || local) &&
      url.username === "" &&
      url.password === ""
    )
  } catch {
    return false
  }
}

const isRouteAuthority = (
  value: JsonValue | undefined
): value is NonNullable<RoutePolicy["authority"]> => {
  if (!isRecord(value ?? null)) return false
  const record = value as { readonly [key: string]: JsonValue }
  return (
    hasOnlyKeys(record, ["audience", "maxDepth", "permissions"]) &&
    typeof record.audience === "string" &&
    isSecureOrigin(record.audience) &&
    isPermissionArray(record.permissions) &&
    (record.maxDepth === undefined || isPositiveInteger(record.maxDepth))
  )
}

const isRoutePolicy = (value: JsonValue): value is RoutePolicy => {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, [
      "additionalRequestBoundComponents",
      "classBoundPolicies",
      "contentDigest",
      "methods",
      "replayable",
      "requiredCoveredHeadersWhenPresent",
      "maxValiditySec",
      "accountVerification",
      "supportedChains",
      "authority"
    ])
  ) {
    return false
  }
  return (
    (value.methods === undefined ||
      isStringArray(value.methods, MAX_METHODS_PER_POLICY)) &&
    (value.replayable === undefined || typeof value.replayable === "boolean") &&
    (value.additionalRequestBoundComponents === undefined ||
      isComponentArray(value.additionalRequestBoundComponents)) &&
    (value.requiredCoveredHeadersWhenPresent === undefined ||
      isHeaderArray(value.requiredCoveredHeadersWhenPresent)) &&
    (value.classBoundPolicies === undefined ||
      isClassBoundPolicies(value.classBoundPolicies)) &&
    (value.contentDigest === undefined ||
      (typeof value.contentDigest === "string" &&
        isContentDigestMode(value.contentDigest))) &&
    (value.maxValiditySec === undefined ||
      isPositiveInteger(value.maxValiditySec)) &&
    (value.accountVerification === undefined ||
      value.accountVerification === "universal" ||
      value.accountVerification === "eoa-only") &&
    (value.supportedChains === undefined ||
      isChainArray(value.supportedChains)) &&
    (value.authority === undefined || isRouteAuthority(value.authority))
  )
}

const isRoutePolicyCandidate = (
  value: JsonValue
): value is RoutePolicy | RoutePolicy[] =>
  isRoutePolicy(value) ||
  (Array.isArray(value) &&
    value.length > 0 &&
    value.length <= MAX_POLICIES_PER_ROUTE &&
    value.every(isRoutePolicy))

type ParsedRoutePolicyConfig = Record<string, RoutePolicy | RoutePolicy[]>

const isRoutePolicyConfig = (
  value: JsonValue
): value is ParsedRoutePolicyConfig =>
  isRecord(value) &&
  Object.keys(value).length <= MAX_ROUTE_POLICIES &&
  Object.entries(value).every(
    ([route, candidate]) =>
      route.length <= 2_048 && isRoutePolicyCandidate(candidate)
  )

const isSecureEndpoint = (value: string | undefined) => {
  if (value === undefined || value.length > 2_048) return false
  try {
    const url = new URL(value)
    const local =
      url.protocol === "http:" &&
      (url.hostname === "localhost" ||
        url.hostname === "127.0.0.1" ||
        url.hostname === "[::1]")
    return (
      url.href === value &&
      (url.protocol === "https:" || local) &&
      url.username === "" &&
      url.password === "" &&
      url.hash === ""
    )
  } catch {
    return false
  }
}

const isDisplayStringArray = (value: JsonValue | undefined) =>
  value === undefined ||
  (isStringArray(value, 16) && value.every((entry) => entry.length <= 1_024))

const isPermissionDefinitionMetadata = (
  value: JsonValue
): value is PermissionDefinitionMetadata => {
  if (
    !isRecord(value) ||
    !hasOnlyKeys(value, ["definition_uri", "description", "display"]) ||
    typeof value.description !== "string" ||
    value.description.length === 0 ||
    value.description.length > 2_048 ||
    (value.definition_uri !== undefined &&
      (typeof value.definition_uri !== "string" ||
        !isSecureEndpoint(value.definition_uri)))
  ) {
    return false
  }
  if (value.display === undefined) return true
  return (
    isRecord(value.display) &&
    hasOnlyKeys(value.display, [
      "dataAccessed",
      "implications",
      "irreversibleEffects",
      "summary"
    ]) &&
    typeof value.display.summary === "string" &&
    value.display.summary.length > 0 &&
    value.display.summary.length <= 2_048 &&
    isDisplayStringArray(value.display.dataAccessed) &&
    isDisplayStringArray(value.display.implications) &&
    isDisplayStringArray(value.display.irreversibleEffects)
  )
}

const isPermissionMetadataMap = (
  value: JsonValue | undefined
): value is Record<string, PermissionDefinitionMetadata> => {
  if (!isRecord(value ?? null)) return false
  const record = value as { readonly [key: string]: JsonValue }
  return (
    Object.keys(record).length <= MAX_PERMISSIONS &&
    Object.entries(record).every(
      ([permission, metadata]) =>
        /^[\x21-\x7e]{1,256}$/.test(permission) &&
        isPermissionDefinitionMetadata(metadata)
    )
  )
}

const isResourceMetadata = (
  value: JsonValue | undefined
): value is NonNullable<DiscoveryDocument["resource"]> => {
  if (!isRecord(value ?? null)) return false
  const record = value as { readonly [key: string]: JsonValue }
  return (
    hasOnlyKeys(record, ["logo_uri", "name", "policy_uri", "terms_uri"]) &&
    typeof record.name === "string" &&
    record.name.length > 0 &&
    record.name.length <= 256 &&
    [record.logo_uri, record.policy_uri, record.terms_uri].every(
      (uri) =>
        uri === undefined || (typeof uri === "string" && isSecureEndpoint(uri))
    )
  )
}

const isDelegationDiscovery = (
  value: JsonValue | undefined
): value is NonNullable<DiscoveryDocument["delegation"]> => {
  if (!isRecord(value ?? null)) return false
  const record = value as { readonly [key: string]: JsonValue }
  return (
    hasOnlyKeys(record, ["max_depth", "registry_chains"]) &&
    isPositiveInteger(record.max_depth) &&
    isChainArray(record.registry_chains)
  )
}

export function formatDiscoveryDocument(
  config: DiscoveryDocumentConfig
): DiscoveryDocument {
  const replayableEnabled =
    config.routePolicy != null &&
    Object.values(config.routePolicy).some(
      (candidate) =>
        candidate !== false &&
        candidate !== undefined &&
        hasReplayableRoutePolicy(candidate)
    )

  if (replayableEnabled && !isSecureEndpoint(config.invalidationEndpoint)) {
    throw new Error(
      "Replayable route policies require a secure invalidation endpoint."
    )
  }

  const routePolicies = config.routePolicy
    ? (Object.fromEntries(
        Object.entries(config.routePolicy).filter(
          (entry): entry is [string, RoutePolicy | RoutePolicy[]] =>
            entry[1] !== false && entry[1] !== undefined
        )
      ) as RoutePolicyConfig)
    : undefined

  const document: DiscoveryDocument = {
    ...(config.verificationEndpoint
      ? { verification_endpoint: config.verificationEndpoint }
      : {}),
    ...(replayableEnabled
      ? { invalidation_endpoint: config.invalidationEndpoint as string }
      : {}),
    max_validity_sec: config.maxValiditySec ?? DEFAULT_MAX_VALIDITY_SEC,
    ...(config.supportedChains === undefined
      ? {}
      : { supported_chains: [...config.supportedChains] }),
    ...(config.accountVerification === undefined
      ? {}
      : { account_verification: config.accountVerification }),
    ...(config.delegation === undefined
      ? {}
      : {
          delegation: {
            max_depth: config.delegation.maxDepth,
            registry_chains: [...config.delegation.registryChains]
          }
        }),
    ...(config.resource === undefined
      ? {}
      : {
          resource: {
            name: config.resource.name,
            ...(config.resource.logoUri === undefined
              ? {}
              : { logo_uri: config.resource.logoUri }),
            ...(config.resource.termsUri === undefined
              ? {}
              : { terms_uri: config.resource.termsUri }),
            ...(config.resource.policyUri === undefined
              ? {}
              : { policy_uri: config.resource.policyUri })
          }
        }),
    ...(config.permissions === undefined
      ? {}
      : { permissions: { ...config.permissions } }),
    ...(config.paymentChallenges === undefined
      ? {}
      : { payment_challenges: config.paymentChallenges }),
    ...(config.signatureKeySchemes === undefined
      ? {}
      : { signature_key_schemes: [...config.signatureKeySchemes] }),
    ...(routePolicies && Object.keys(routePolicies).length > 0
      ? { route_policies: routePolicies }
      : {})
  }
  if (parseDiscoveryDocument(JSON.stringify(document)) === null) {
    throw new Error("ERC-8128 discovery configuration is invalid.")
  }
  return document
}

function hasReplayableRoutePolicy(
  candidate: RoutePolicy | RoutePolicy[]
): boolean {
  const policies = Array.isArray(candidate) ? candidate : [candidate]
  return policies.some((policy) => policy.replayable === true)
}

export const parseDiscoveryDocument = (
  value: string
): DiscoveryDocument | null => {
  if (new TextEncoder().encode(value).length > MAX_DISCOVERY_DOCUMENT_BYTES) {
    return null
  }
  let parsed: JsonValue
  try {
    parsed = JSON.parse(value) as JsonValue
  } catch {
    return null
  }
  if (
    !isRecord(parsed) ||
    !hasOnlyKeys(parsed, [
      "invalidation_endpoint",
      "max_validity_sec",
      "supported_chains",
      "account_verification",
      "delegation",
      "resource",
      "permissions",
      "payment_challenges",
      "signature_key_schemes",
      "route_policies",
      "verification_endpoint"
    ]) ||
    typeof parsed.max_validity_sec !== "number" ||
    !Number.isSafeInteger(parsed.max_validity_sec) ||
    parsed.max_validity_sec <= 0 ||
    (parsed.supported_chains !== undefined &&
      !isChainArray(parsed.supported_chains)) ||
    (parsed.account_verification !== undefined &&
      parsed.account_verification !== "universal" &&
      parsed.account_verification !== "eoa-only") ||
    (parsed.delegation !== undefined &&
      !isDelegationDiscovery(parsed.delegation)) ||
    (parsed.resource !== undefined && !isResourceMetadata(parsed.resource)) ||
    (parsed.permissions !== undefined &&
      !isPermissionMetadataMap(parsed.permissions)) ||
    (parsed.payment_challenges !== undefined &&
      typeof parsed.payment_challenges !== "boolean") ||
    (parsed.signature_key_schemes !== undefined &&
      (!Array.isArray(parsed.signature_key_schemes) ||
        parsed.signature_key_schemes.length !== 1 ||
        parsed.signature_key_schemes[0] !== "eip155")) ||
    (parsed.verification_endpoint !== undefined &&
      (typeof parsed.verification_endpoint !== "string" ||
        !isSecureEndpoint(parsed.verification_endpoint))) ||
    (parsed.invalidation_endpoint !== undefined &&
      (typeof parsed.invalidation_endpoint !== "string" ||
        !isSecureEndpoint(parsed.invalidation_endpoint))) ||
    (parsed.route_policies !== undefined &&
      !isRoutePolicyConfig(parsed.route_policies))
  ) {
    return null
  }

  const document: DiscoveryDocument = {
    max_validity_sec: parsed.max_validity_sec,
    ...(parsed.supported_chains === undefined
      ? {}
      : { supported_chains: parsed.supported_chains }),
    ...(parsed.account_verification === undefined
      ? {}
      : { account_verification: parsed.account_verification }),
    ...(parsed.delegation === undefined
      ? {}
      : { delegation: parsed.delegation }),
    ...(parsed.resource === undefined ? {} : { resource: parsed.resource }),
    ...(parsed.permissions === undefined
      ? {}
      : { permissions: parsed.permissions }),
    ...(parsed.payment_challenges === undefined
      ? {}
      : { payment_challenges: parsed.payment_challenges }),
    ...(parsed.signature_key_schemes === undefined
      ? {}
      : { signature_key_schemes: ["eip155"] }),
    ...(typeof parsed.verification_endpoint === "string"
      ? { verification_endpoint: parsed.verification_endpoint }
      : {}),
    ...(typeof parsed.invalidation_endpoint === "string"
      ? { invalidation_endpoint: parsed.invalidation_endpoint }
      : {}),
    ...(parsed.route_policies === undefined
      ? {}
      : { route_policies: parsed.route_policies })
  }
  const replayable =
    document.route_policies !== undefined &&
    Object.values(document.route_policies).some(
      (candidate) =>
        candidate !== undefined && hasReplayableRoutePolicy(candidate)
    )
  return replayable && document.invalidation_endpoint === undefined
    ? null
    : document
}

import type {
  ComponentIdentifier,
  CoveredComponent,
  DiscoveryDocument,
  DiscoveryDocumentConfig,
  DiscoveryRoutePolicy,
  DiscoveryRoutePolicyConfig,
  RoutePolicy
} from "../types"
import {
  parseDelegationComponent,
  serializeDelegationComponent
} from "./delegation/delegationField"
import { MAX_DELEGATION_PERMISSION_ENTRIES } from "./delegation/limits"
import { normalizeRequiredCoveredHeaders } from "./policies/requiredCoveredHeaders"

const MAX_DISCOVERY_DOCUMENT_BYTES = 65_536
const MAX_ROUTE_POLICIES = 128
const MAX_POLICIES_PER_ROUTE = 16
const MAX_COMPONENTS_PER_POLICY = 32
const MAX_METHODS_PER_POLICY = 16
const MAX_CHAINS = 32
const MAX_JSON_DEPTH = 32
const MAX_JSON_MEMBERS = 4_096
const MAX_SAFE_POSITIVE_INTEGER = 9_007_199_254_740_991
const sfTokenPattern = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]{0,255}$/
const httpTokenPattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

type JsonValue =
  | boolean
  | null
  | number
  | string
  | JsonValue[]
  | { readonly [key: string]: JsonValue }

type JsonRecord = { readonly [key: string]: JsonValue }

const isRecord = (value: JsonValue | undefined): value is JsonRecord =>
  typeof value === "object" && value !== null && !Array.isArray(value)

const isPositiveInteger = (value: JsonValue | undefined): value is number =>
  typeof value === "number" &&
  Number.isSafeInteger(value) &&
  value > 0 &&
  value <= MAX_SAFE_POSITIVE_INTEGER

const canonicalChain = (chainId: number) => `eip155:${chainId}`

const parseChain = (value: JsonValue): string | null => {
  if (typeof value !== "string") return null
  const match = /^eip155:([1-9]\d*)$/.exec(value)
  if (match === null) return null
  const chainId = Number(match[1])
  return Number.isSafeInteger(chainId) && canonicalChain(chainId) === value
    ? value
    : null
}

const parseChainArray = (value: JsonValue | undefined): string[] | null => {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > MAX_CHAINS
  ) {
    return null
  }
  const chains = value.map(parseChain)
  if (chains.some((chain) => chain === null)) return null
  const parsed = chains as string[]
  return new Set(parsed).size === parsed.length ? parsed : null
}

const isHttpsUrl = (value: string) => {
  try {
    const url = new URL(value)
    return (
      url.href === value &&
      url.protocol === "https:" &&
      url.username === "" &&
      url.password === "" &&
      url.hash === ""
    )
  } catch {
    return false
  }
}

const isLoopbackResourceUrl = (value: string) => {
  try {
    const url = new URL(value)
    return (
      url.href === value &&
      url.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) &&
      url.username === "" &&
      url.password === "" &&
      url.hash === ""
    )
  } catch {
    return false
  }
}

const isCanonicalHttpsOrigin = (value: string) => {
  try {
    const url = new URL(value)
    return (
      url.protocol === "https:" &&
      url.origin === value &&
      url.username === "" &&
      url.password === "" &&
      !url.hostname.endsWith(".")
    )
  } catch {
    return false
  }
}

const isRouteKey = (value: string) =>
  value === "default" ||
  (value.startsWith("/") &&
    !value.includes("?") &&
    !value.includes("#") &&
    (!value.includes("*") ||
      (value.endsWith("/*") && value.indexOf("*") === value.length - 1)))

const serializeConfiguredComponent = (value: CoveredComponent) =>
  serializeDelegationComponent(
    typeof value === "string" ? { name: value } : value
  )

const normalizeDiscoveryComponent = (value: string): string | null => {
  try {
    if (value.length === 0 || value.length > 2_048) {
      return null
    }
    const component = parseDelegationComponent(value)
    return serializeDelegationComponent(component) === value ? value : null
  } catch {
    return null
  }
}

const parseStringArray = (
  value: JsonValue | undefined,
  maximum: number,
  valid: (entry: string) => boolean,
  allowEmpty = false
): string[] | null => {
  if (
    !Array.isArray(value) ||
    (!allowEmpty && value.length === 0) ||
    value.length > maximum
  ) {
    return null
  }
  const entries: string[] = []
  for (const entry of value) {
    if (typeof entry !== "string" || !valid(entry)) return null
    entries.push(entry)
  }
  return new Set(entries).size === entries.length ? entries : null
}

const formatRoutePolicy = (policy: RoutePolicy): DiscoveryRoutePolicy => {
  const required = [
    ...new Set(
      (policy.additionalRequestBoundComponents ?? []).map(
        serializeConfiguredComponent
      )
    )
  ]
  const requiredWhenPresent = [
    ...new Set(
      normalizeRequiredCoveredHeaders(
        policy.requiredCoveredHeadersWhenPresent
      ).map(serializeConfiguredComponent)
    )
  ]
  const maxDepth = minimumPositiveInteger(
    policy.maxDelegationDepth,
    policy.authority?.maxDepth
  )
  return {
    ...(policy.methods === undefined ? {} : { methods: [...policy.methods] }),
    ...(policy.maxValiditySec === undefined
      ? {}
      : { max_validity_sec: policy.maxValiditySec }),
    ...(required.length === 0 ? {} : { required_components: required }),
    ...(requiredWhenPresent.length === 0
      ? {}
      : { required_components_when_present: requiredWhenPresent }),
    ...(policy.replayable === undefined
      ? {}
      : { replay: policy.replayable ? "either" : "non-replayable" }),
    ...(policy.contentDigest === undefined
      ? {}
      : {
          content_digest:
            policy.contentDigest === "require" ? "required" : "request-body"
        }),
    ...(policy.accountVerification === undefined
      ? {}
      : { account_verification: policy.accountVerification }),
    ...(maxDepth === undefined ? {} : { max_depth: maxDepth }),
    ...(policy.authority === undefined
      ? {}
      : {
          ...(policy.authority.audience === undefined
            ? {}
            : { audience: policy.authority.audience }),
          ...(policy.authority.permissions === undefined
            ? {}
            : { permissions: [...policy.authority.permissions] }),
          ...(policy.authority.maxGrantValiditySec === undefined
            ? {}
            : {
                max_grant_validity_sec: policy.authority.maxGrantValiditySec
              })
        })
  }
}

const minimumPositiveInteger = (
  ...values: Array<number | undefined>
): number | undefined => {
  const present = values.filter((value): value is number => value !== undefined)
  return present.length === 0 ? undefined : Math.min(...present)
}

const parseRoutePolicy = (value: JsonValue): DiscoveryRoutePolicy | null => {
  if (!isRecord(value)) return null
  const policy: DiscoveryRoutePolicy = {}
  if (value.methods !== undefined) {
    const methods = parseStringArray(
      value.methods,
      MAX_METHODS_PER_POLICY,
      (entry) => httpTokenPattern.test(entry)
    )
    if (methods === null) return null
    policy.methods = methods
  }
  if (value.max_validity_sec !== undefined) {
    if (!isPositiveInteger(value.max_validity_sec)) return null
    policy.max_validity_sec = value.max_validity_sec
  }
  if (value.required_components !== undefined) {
    const components = parseStringArray(
      value.required_components,
      MAX_COMPONENTS_PER_POLICY,
      (entry) => normalizeDiscoveryComponent(entry) !== null,
      true
    )
    if (components === null) return null
    policy.required_components = components
  }
  if (value.required_components_when_present !== undefined) {
    const components = parseStringArray(
      value.required_components_when_present,
      MAX_COMPONENTS_PER_POLICY,
      (entry) => normalizeDiscoveryComponent(entry) !== null,
      true
    )
    if (components === null) return null
    try {
      normalizeRequiredCoveredHeaders(
        components.map((component) => parseDelegationComponent(component))
      )
    } catch {
      return null
    }
    policy.required_components_when_present = components
  }
  if (value.replay !== undefined) {
    if (value.replay !== "non-replayable" && value.replay !== "either") {
      return null
    }
    policy.replay = value.replay
  }
  if (value.content_digest !== undefined) {
    if (
      value.content_digest !== "request-body" &&
      value.content_digest !== "required"
    ) {
      return null
    }
    policy.content_digest = value.content_digest
  }
  if (value.account_verification !== undefined) {
    if (
      value.account_verification !== "universal" &&
      value.account_verification !== "eoa-only"
    ) {
      return null
    }
    policy.account_verification = value.account_verification
  }
  if (value.permissions !== undefined) {
    const permissions = parseStringArray(
      value.permissions,
      MAX_DELEGATION_PERMISSION_ENTRIES,
      (entry) => sfTokenPattern.test(entry)
    )
    if (permissions !== null) policy.permissions = permissions
  }
  if (value.audience !== undefined) {
    if (
      typeof value.audience !== "string" ||
      !isCanonicalHttpsOrigin(value.audience)
    ) {
      // Invalid ERC-8395 discovery extensions are ignored independently.
    } else {
      policy.audience = value.audience
    }
  }
  for (const key of ["max_depth", "max_grant_validity_sec"] as const) {
    const candidate = value[key]
    if (candidate === undefined) continue
    if (isPositiveInteger(candidate)) policy[key] = candidate
  }
  return policy
}

const canonicalJson = (value: JsonValue): string => {
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(",")}]`
  }
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map(
        (key) =>
          `${JSON.stringify(key)}:${canonicalJson(value[key] as JsonValue)}`
      )
      .join(",")}}`
  }
  return JSON.stringify(value)
}

const hasBoundedJsonShape = (
  value: JsonValue,
  depth = 0,
  state = { members: 0 }
): boolean => {
  if (depth > MAX_JSON_DEPTH) return false
  if (Array.isArray(value)) {
    state.members += value.length
    return (
      state.members <= MAX_JSON_MEMBERS &&
      value.every((entry) => hasBoundedJsonShape(entry, depth + 1, state))
    )
  }
  if (!isRecord(value)) return true
  const entries = Object.entries(value)
  state.members += entries.length
  return (
    state.members <= MAX_JSON_MEMBERS &&
    entries.every(([, entry]) => hasBoundedJsonShape(entry, depth + 1, state))
  )
}

const parseRoutePolicies = (
  value: JsonValue | undefined
): DiscoveryRoutePolicyConfig | null => {
  if (!isRecord(value) || Object.keys(value).length > MAX_ROUTE_POLICIES) {
    return null
  }
  const policies: DiscoveryRoutePolicyConfig = {}
  for (const [route, candidate] of Object.entries(value)) {
    if (!isRouteKey(route)) return null
    if (Array.isArray(candidate)) {
      if (candidate.length === 0 || candidate.length > MAX_POLICIES_PER_ROUTE) {
        return null
      }
      const parsed = candidate.map(parseRoutePolicy)
      if (parsed.some((entry) => entry === null)) return null
      policies[route] = parsed as DiscoveryRoutePolicy[]
    } else {
      const parsed = parseRoutePolicy(candidate)
      if (parsed === null) return null
      policies[route] = parsed
    }
  }
  return policies
}

export function formatDiscoveryDocument(
  config: DiscoveryDocumentConfig,
  options: { allowLoopbackResourceUris?: boolean } = {}
): DiscoveryDocument {
  const routePolicies = config.routePolicy
    ? (Object.fromEntries(
        Object.entries(config.routePolicy)
          .filter(
            (entry): entry is [string, RoutePolicy | RoutePolicy[]] =>
              entry[1] !== false && entry[1] !== undefined
          )
          .map(([route, candidate]) => [
            route,
            Array.isArray(candidate)
              ? candidate.map(formatRoutePolicy)
              : formatRoutePolicy(candidate)
          ])
      ) as DiscoveryRoutePolicyConfig)
    : undefined
  const document: DiscoveryDocument = {
    ...(config.maxValiditySec === undefined
      ? {}
      : { max_validity_sec: config.maxValiditySec }),
    ...(config.supportedChains === undefined
      ? {}
      : { chains: config.supportedChains.map(canonicalChain) }),
    ...(config.accountVerification === undefined
      ? {}
      : { account_verification: config.accountVerification }),
    ...(config.invalidationEndpoint === undefined
      ? {}
      : { invalidation_endpoint: config.invalidationEndpoint }),
    ...(config.resource === undefined
      ? {}
      : {
          name: config.resource.name,
          ...(config.resource.termsUri === undefined
            ? {}
            : { terms_uri: config.resource.termsUri }),
          ...(config.resource.privacyUri === undefined
            ? {}
            : { privacy_uri: config.resource.privacyUri })
        }),
    ...(config.permissions === undefined
      ? {}
      : { permissions: { ...config.permissions } }),
    ...(config.paymentChallenges === undefined
      ? {}
      : { payment_challenges: config.paymentChallenges }),
    ...(config.delegation === undefined
      ? {}
      : {
          delegation: {
            max_depth: config.delegation.maxDepth,
            registry_chains:
              config.delegation.registryChains.map(canonicalChain)
          }
        }),
    ...(routePolicies === undefined || Object.keys(routePolicies).length === 0
      ? {}
      : { route_policies: routePolicies })
  }
  const serialized = JSON.stringify(document)
  const parsed = parseDiscoveryDocument(serialized, options)
  if (
    parsed === null ||
    canonicalJson(parsed as JsonValue) !==
      canonicalJson(JSON.parse(serialized) as JsonValue)
  ) {
    throw new Error("ERC-8128 discovery configuration is invalid.")
  }
  return document
}

export const parseDiscoveryDocument = (
  value: string,
  {
    allowLoopbackResourceUris = false
  }: { allowLoopbackResourceUris?: boolean } = {}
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
  if (!isRecord(parsed) || !hasBoundedJsonShape(parsed)) return null
  const document: DiscoveryDocument = {}
  if (parsed.max_validity_sec !== undefined) {
    if (!isPositiveInteger(parsed.max_validity_sec)) return null
    document.max_validity_sec = parsed.max_validity_sec
  }
  if (parsed.chains !== undefined) {
    const chains = parseChainArray(parsed.chains)
    if (chains === null) return null
    document.chains = chains
  }
  if (parsed.account_verification !== undefined) {
    if (
      parsed.account_verification !== "universal" &&
      parsed.account_verification !== "eoa-only"
    ) {
      return null
    }
    document.account_verification = parsed.account_verification
  }
  if (parsed.invalidation_endpoint !== undefined) {
    if (
      typeof parsed.invalidation_endpoint !== "string" ||
      !isHttpsUrl(parsed.invalidation_endpoint)
    ) {
      return null
    }
    document.invalidation_endpoint = parsed.invalidation_endpoint
  }
  for (const key of ["name", "terms_uri", "privacy_uri"] as const) {
    const candidate = parsed[key]
    if (candidate === undefined) continue
    if (
      typeof candidate !== "string" ||
      candidate.length === 0 ||
      candidate.length > 2_048 ||
      (key !== "name" &&
        !isHttpsUrl(candidate) &&
        !(allowLoopbackResourceUris && isLoopbackResourceUrl(candidate)))
    ) {
      return null
    }
    document[key] = candidate
  }
  if (parsed.permissions !== undefined) {
    if (!isRecord(parsed.permissions)) return null
    const entries = Object.entries(parsed.permissions)
    if (
      entries.length > MAX_DELEGATION_PERMISSION_ENTRIES ||
      entries.some(
        ([permission, description]) =>
          !sfTokenPattern.test(permission) ||
          typeof description !== "string" ||
          description.length === 0 ||
          description.length > 2_048
      )
    ) {
      return null
    }
    document.permissions = Object.fromEntries(entries) as Record<string, string>
  }
  if (parsed.payment_challenges !== undefined) {
    if (typeof parsed.payment_challenges !== "boolean") return null
    document.payment_challenges = parsed.payment_challenges
  }
  if (parsed.delegation !== undefined) {
    if (!isRecord(parsed.delegation)) return null
    const maxDepth = parsed.delegation.max_depth
    const registryChains = parseChainArray(parsed.delegation.registry_chains)
    if (!isPositiveInteger(maxDepth) || registryChains === null) return null
    document.delegation = {
      max_depth: maxDepth,
      registry_chains: registryChains
    }
  }
  if (parsed.route_policies !== undefined) {
    const policies = parseRoutePolicies(parsed.route_policies)
    if (policies === null) return null
    document.route_policies = policies
  }
  return document
}

export const discoveryPolicyComponents = (
  policy: DiscoveryRoutePolicy | undefined
): ComponentIdentifier[] =>
  (policy?.required_components ?? []).map((value) =>
    parseDelegationComponent(value)
  )

const discoveryPolicyComponentsWhenPresent = (
  policy: DiscoveryRoutePolicy | undefined
): ComponentIdentifier[] =>
  (policy?.required_components_when_present ?? []).map((value) =>
    parseDelegationComponent(value)
  )

export const discoveryRoutePolicyToRoutePolicy = (
  policy: DiscoveryRoutePolicy | undefined
): RoutePolicy | undefined => {
  if (policy === undefined) return undefined
  const authority =
    policy.audience === undefined &&
    policy.permissions === undefined &&
    policy.max_grant_validity_sec === undefined
      ? undefined
      : {
          ...(policy.audience === undefined
            ? {}
            : { audience: policy.audience }),
          ...(policy.permissions === undefined
            ? {}
            : { permissions: policy.permissions }),
          ...(policy.max_grant_validity_sec === undefined
            ? {}
            : { maxGrantValiditySec: policy.max_grant_validity_sec })
        }
  return {
    ...(policy.methods === undefined ? {} : { methods: policy.methods }),
    ...(policy.max_validity_sec === undefined
      ? {}
      : { maxValiditySec: policy.max_validity_sec }),
    ...(policy.required_components === undefined
      ? {}
      : {
          additionalRequestBoundComponents: discoveryPolicyComponents(policy)
        }),
    ...(policy.required_components_when_present === undefined
      ? {}
      : {
          requiredCoveredHeadersWhenPresent:
            discoveryPolicyComponentsWhenPresent(policy)
        }),
    ...(policy.replay === undefined
      ? {}
      : { replayable: policy.replay === "either" }),
    ...(policy.content_digest === undefined
      ? {}
      : {
          contentDigest:
            policy.content_digest === "required" ? "require" : "auto"
        }),
    ...(policy.account_verification === undefined
      ? {}
      : { accountVerification: policy.account_verification }),
    ...(policy.max_depth === undefined
      ? {}
      : { maxDelegationDepth: policy.max_depth }),
    ...(authority === undefined ? {} : { authority })
  }
}

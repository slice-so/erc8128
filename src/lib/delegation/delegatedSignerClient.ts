import { signDelegatedRequest } from "../../sign"
import type {
  DelegatedHttpSigner,
  DelegatedSignerClientOptions,
  DelegationAudiencePolicy,
  DelegationChain,
  FetchOptions,
  SignerClient,
  SignOptions
} from "../../types"
import { discoveryRoutePolicyToRoutePolicy } from "../discoveryDocument"
import { Erc8128Error } from "../Erc8128Error"
import { componentIdentifierEquals } from "../engine/componentIdentifier"
import { collectSignatureLabels } from "../engine/signatureLabels"
import { invokeFetch } from "../invokeFetch"
import { matchRoutePolicy } from "../matchRoutePolicy"
import { routeRequiredComponentsForRequest } from "../policies/routeRequiredComponents"
import { SHORT_REPLAYABLE_MAX_VALIDITY_SEC } from "../replayable"
import { resolveContentDigestMode } from "../resolveContentDigest"
import { sanitizeUrl, unixNow } from "../utilities"
import { getDelegateId } from "./delegateProfile"
import {
  DEFAULT_MAX_DELEGATION_CHAIN_DEPTH,
  effectiveDelegationChainDepth,
  resolveDelegationField
} from "./delegationChain"
import {
  assertDelegationChainDepth,
  DELEGATION_COMPONENT,
  DELEGATION_FIELD_NAME,
  formatDelegationField,
  normalizeAudienceOrigin
} from "./delegationField"

const REQUEST_INIT_KEYS = new Set([
  "method",
  "headers",
  "body",
  "signal",
  "credentials",
  "mode",
  "cache",
  "redirect",
  "referrer",
  "integrity",
  "keepalive",
  "window"
])

export function createDelegatedSignerClient(
  session: DelegatedHttpSigner,
  delegation: DelegationChain,
  defaults?: DelegatedSignerClientOptions
): SignerClient {
  const audiencePolicy = {
    allowLoopbackAudiences: defaults?.allowLoopbackAudiences === true
  }
  const fieldValue = formatDelegationField(delegation)
  const resolved = resolveDelegationField(
    fieldValue,
    audiencePolicy,
    DEFAULT_MAX_DELEGATION_CHAIN_DEPTH
  ).chain
  const leaf = resolved.chain.links.at(-1)?.grant
  if (leaf === undefined) {
    throw new Erc8128Error("INVALID_OPTIONS", "Delegation Chain is empty.")
  }
  const leafGrant = leaf
  const expectedDelegate =
    "delegateProfile" in session
      ? getDelegateId(session)
      : `eip155:${session.chainId}:${session.address.toLowerCase()}`
  if (
    getDelegateId(leaf) !== expectedDelegate ||
    ("delegateProfile" in session &&
      session.delegateProfile !== leaf.delegateProfile)
  ) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Session signer does not match the Leaf Delegate."
    )
  }

  const serverConfigs = new Map(
    defaults?.serverConfigs
      ? Object.entries(defaults.serverConfigs).map(([origin, config]) => [
          normalizeAudienceOrigin(origin, audiencePolicy),
          config
        ])
      : []
  )

  async function signRequestForDelegation(
    input: RequestInfo,
    init: RequestInit | undefined,
    options: SignOptions | undefined
  ): Promise<Request> {
    const request = new Request(input, init)
    assertAudience(request.url, resolved.effectiveAudiences, audiencePolicy)
    const requestOrigin = sanitizeUrl(request.url).origin
    const serverConfig = serverConfigs.get(requestOrigin)
    const discoveryRoutePolicy = matchRoutePolicy(
      request.method,
      sanitizeUrl(request.url).pathname,
      serverConfig?.route_policies
    )
    const routePolicy = discoveryRoutePolicyToRoutePolicy(discoveryRoutePolicy)
    // The chain was resolved once above; only the advertised depth varies.
    assertDelegationChainDepth(
      resolved.chain.links.length,
      effectiveDelegationChainDepth(
        serverConfig?.delegation?.max_depth,
        discoveryRoutePolicy?.max_depth
      )
    )
    const now = unixNow()
    const created = Math.max(
      options?.created ?? defaults?.created ?? now,
      leafGrant.validAfter
    )
    const requestedReplayable =
      options?.nonce === null ||
      (options?.nonce === undefined &&
        (defaults?.nonce === null || defaults?.preferReplayable === true))
    const replayable =
      requestedReplayable &&
      (serverConfig === undefined || routePolicy?.replayable === true)
    if (replayable && resolved.effectiveRequireNonReplayable) {
      throw new Erc8128Error(
        "INVALID_OPTIONS",
        "Delegation requires non-replayable requests."
      )
    }
    const requestedTtl = Math.min(
      options?.ttlSeconds ?? defaults?.ttlSeconds ?? 60,
      serverConfig?.max_validity_sec ?? Number.POSITIVE_INFINITY,
      routePolicy?.maxValiditySec ?? Number.POSITIVE_INFINITY,
      resolved.effectiveMaxRequestValiditySeconds,
      // A destination advertising no early invalidation accepts a Replayable
      // signature only within the window expiration alone invalidates.
      replayable &&
        serverConfig !== undefined &&
        serverConfig.invalidation_endpoint === undefined
        ? SHORT_REPLAYABLE_MAX_VALIDITY_SEC
        : Number.POSITIVE_INFINITY
    )
    const expires = Math.min(
      options?.expires ?? defaults?.expires ?? created + requestedTtl,
      created + requestedTtl,
      leafGrant.validUntil
    )
    if (expires <= created) {
      throw new Erc8128Error("INVALID_OPTIONS", "Delegation has expired.")
    }

    const headers = new Headers(request.headers)
    headers.set(DELEGATION_FIELD_NAME, fieldValue)
    const preparedRequest = new Request(request, { headers })
    const labels = collectSignatureLabels(
      headers.get("signature-input"),
      headers.get("signature")
    )
    let label = options?.label ?? defaults?.label ?? "request"
    let suffix = 2
    while (labels.has(label)) {
      label = `${options?.label ?? defaults?.label ?? "request"}${suffix}`
      suffix += 1
    }
    const components = [...resolved.effectiveRequiredComponents]
    for (const component of [
      ...(defaults?.components ?? []),
      ...(options?.components ?? []),
      ...(routePolicy?.additionalRequestBoundComponents ?? []),
      ...routeRequiredComponentsForRequest(preparedRequest, routePolicy)
    ]) {
      if (
        !components.some((existing) =>
          componentIdentifierEquals(existing, component)
        )
      ) {
        components.push(
          typeof component === "string" ? { name: component } : component
        )
      }
    }
    components.push(DELEGATION_COMPONENT)
    return signDelegatedRequest(preparedRequest, session, {
      ...defaults,
      ...options,
      label,
      nonce: replayable
        ? null
        : options?.nonce === null || defaults?.nonce === null
          ? undefined
          : (options?.nonce ?? defaults?.nonce),
      created,
      expires,
      contentDigest: resolveContentDigestMode(
        options?.contentDigest ?? defaults?.contentDigest,
        routePolicy?.contentDigest
      ),
      components
    })
  }

  const signRequestBound: SignerClient["signRequest"] = async (
    input: RequestInfo,
    initOrOptions?: RequestInit | SignOptions,
    options?: SignOptions
  ) => {
    const split = splitInitAndOptions(initOrOptions, options)
    return signRequestForDelegation(input, split.init, split.options)
  }

  const fetchBound: SignerClient["fetch"] = async (
    input: RequestInfo,
    initOrOptions?: RequestInit | FetchOptions,
    options?: FetchOptions
  ) => {
    const split = splitInitAndOptions<FetchOptions>(initOrOptions, options)
    const fetchImpl = split.options?.fetch ?? defaults?.fetch
    const signed = await signRequestForDelegation(
      input,
      split.init,
      split.options
    )
    return invokeFetch(fetchImpl, signed)
  }

  return {
    signRequest: signRequestBound,
    fetch: fetchBound,
    signedFetch: fetchBound,
    setServerConfig(origin, config) {
      const normalized = normalizeAudienceOrigin(origin, audiencePolicy)
      if (config === null) serverConfigs.delete(normalized)
      else serverConfigs.set(normalized, config)
    }
  }
}

function splitInitAndOptions<T extends SignOptions>(
  initOrOptions?: RequestInit | T,
  options?: T
): { init?: RequestInit; options?: T } {
  if (options !== undefined)
    return { init: initOrOptions as RequestInit, options }
  if (
    initOrOptions &&
    Object.keys(initOrOptions).some((key) => REQUEST_INIT_KEYS.has(key))
  ) {
    return { init: initOrOptions as RequestInit }
  }
  return { options: initOrOptions as T | undefined }
}

function assertAudience(
  urlValue: string,
  audiences: string[],
  audiencePolicy: DelegationAudiencePolicy
): void {
  const origin = normalizeAudienceOrigin(
    sanitizeUrl(urlValue).origin,
    audiencePolicy
  )
  if (!audiences.includes(origin)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      `Origin ${origin} is outside the delegation Audience.`
    )
  }
}

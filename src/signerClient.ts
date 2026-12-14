import { discoveryRoutePolicyToRoutePolicy } from "./lib/discoveryDocument"
import { Erc8128Error } from "./lib/Erc8128Error"
import { matchRoutePolicy } from "./lib/matchRoutePolicy"
import { bufferRequest, fetchWithNonceRetry } from "./lib/nonceRetry"
import { normalizeComponentsList } from "./lib/policies/normalizePolicies"
import { routeRequiredComponentsForRequest } from "./lib/policies/routeRequiredComponents"
import {
  acceptsReplayable,
  readReplayIntent,
  resolveReplay,
  SHORT_REPLAYABLE_MAX_VALIDITY_SEC
} from "./lib/replayable"
import { resolveAuthorizedPosture } from "./lib/resolveAuthorizedPosture"
import { resolvePosture } from "./lib/resolvePosture"
import { sanitizeUrl, toRequest } from "./lib/utilities"
import { signRequest } from "./sign"
import type {
  DiscoveryDocument,
  EthHttpSigner,
  FetchOptions,
  SignerClient,
  SignerClientOptions,
  SignOptions
} from "./types"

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

function isRequestInit(value: object | null | undefined): value is RequestInit {
  if (!value || typeof value !== "object") return false
  for (const key of REQUEST_INIT_KEYS) {
    if (key in value) return true
  }
  return false
}

function splitInitAndOpts<TOpts extends SignOptions>(
  initOrOpts?: RequestInit | TOpts,
  opts?: TOpts
): { init?: RequestInit; opts?: TOpts } {
  if (opts !== undefined)
    return { init: initOrOpts as RequestInit | undefined, opts }
  if (isRequestInit(initOrOpts)) return { init: initOrOpts }
  return { opts: initOrOpts as TOpts | undefined }
}

/**
 * Extract origin, method, and pathname from a RequestInfo, factoring in an
 * optional RequestInit that may override the method.
 */
function extractRequestInfo(request: Request): {
  origin: string
  method: string
  pathname: string
} {
  const url = sanitizeUrl(request.url)
  return {
    origin: url.origin,
    method: request.method,
    pathname: url.pathname
  }
}

function normalizeServerConfigOrigin(value: string): string {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      `Server config key must be an absolute HTTP(S) origin: ${value}`
    )
  }
  if (
    (url.protocol !== "https:" && url.protocol !== "http:") ||
    url.username !== "" ||
    url.password !== "" ||
    url.pathname !== "/" ||
    url.search !== "" ||
    url.hash !== ""
  ) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      `Server config key must contain only an HTTP(S) origin: ${value}`
    )
  }
  return url.origin
}

/** Bind a signer and defaults for repeated requests. Per-call options still respect the authorization policy. */
export function createSignerClient(
  signer: EthHttpSigner,
  defaults?: SignerClientOptions
): SignerClient {
  const {
    authorizationExpiresAt,
    authorizationPolicy,
    serverConfigs: initialServerConfigs,
    preferReplayable = false,
    ...baseSignOpts
  } = defaults ?? {}

  const serverConfigs = new Map<string, DiscoveryDocument>(
    initialServerConfigs
      ? Object.entries(initialServerConfigs).map(([origin, config]) => [
          normalizeServerConfigOrigin(origin),
          config
        ])
      : []
  )

  /**
   * Resolve the final SignOptions for a request, applying the posture system
   * when appropriate, and whether the request may take the nonce retry.
   *
   * Per-call `callOpts` can explicitly set `binding`/`nonce`/`components` to
   * bypass posture resolution entirely. `forceNonce` signs as a per-call
   * `replayable: false` would.
   */
  function resolveOpts(
    callOpts: SignOptions | undefined, // Per-call options
    request: Request,
    forceNonce = false
  ): { options: SignOptions & { fetch?: typeof fetch }; retryable: boolean } {
    const call = forceNonce ? "nonce" : readReplayIntent(callOpts)
    const client = readReplayIntent(baseSignOpts)
    const intent = call ?? client
    // Whenever the request takes a nonce, a given one is used, else one is generated.
    const nonce = callOpts?.nonce ?? baseSignOpts.nonce ?? undefined
    const mergedOptions: SignOptions = {
      ...baseSignOpts,
      ...callOpts,
      nonce: intent === "nonce-less" ? null : nonce,
      replayable: intent === undefined ? undefined : intent === "nonce-less"
    }

    const { origin, method, pathname } = extractRequestInfo(request)
    const serverConfig = serverConfigs.get(origin)
    const routePolicy = discoveryRoutePolicyToRoutePolicy(
      matchRoutePolicy(method, pathname, serverConfig?.route_policies)
    )
    const applyRouteRequirements = (
      options: SignOptions & { fetch?: typeof fetch }
    ) => {
      const required = routeRequiredComponentsForRequest(request, routePolicy)
      if (required.length === 0) return options
      return {
        ...options,
        components: normalizeComponentsList([
          ...(options.components ?? []),
          ...required
        ])
      }
    }
    const now = Math.floor(Date.now() / 1_000)
    const { nonceLess, byPreference } = resolveReplay({
      call,
      client,
      preferReplayable,
      documentPresent: serverConfig !== undefined,
      routeAllowsReplayable: acceptsReplayable(routePolicy),
      routeRejectsNonce: routePolicy?.nonce === "unsupported"
    })
    if (authorizationPolicy === undefined) {
      const posture = resolvePosture(
        method,
        pathname,
        serverConfig,
        mergedOptions,
        nonceLess ? "replayable" : "non-replayable"
      )
      const created = mergedOptions.created ?? now
      const remainingAuthorizationSeconds =
        authorizationExpiresAt === undefined
          ? Number.POSITIVE_INFINITY
          : authorizationExpiresAt - created
      if (remainingAuthorizationSeconds <= 0) {
        throw new Erc8128Error(
          "INVALID_OPTIONS",
          "The signing authorization has expired."
        )
      }
      const retryable = nonceLess && byPreference
      const maximumTtlSeconds = Math.min(
        posture.maximumTtlSeconds,
        remainingAuthorizationSeconds,
        // A document already caps a Replayable window in resolvePosture.
        retryable && serverConfig === undefined
          ? SHORT_REPLAYABLE_MAX_VALIDITY_SEC
          : Number.POSITIVE_INFINITY
      )
      const expires = Math.min(
        mergedOptions.expires ?? created + posture.defaultTtlSeconds,
        created + maximumTtlSeconds
      )
      return {
        options: applyRouteRequirements({
          ...mergedOptions,
          binding: posture.binding,
          nonce: posture.replay === "replayable" ? null : nonce,
          replayable: posture.replay === "replayable",
          components: posture.components,
          contentDigest: posture.contentDigest,
          created,
          expires,
          ttlSeconds: posture.defaultTtlSeconds
        }),
        retryable
      }
    }

    const posture = resolveAuthorizedPosture({
      authorizationPolicy,
      invalidationAvailable: serverConfig?.invalidation_endpoint !== undefined,
      preferReplayable: byPreference,
      ...(authorizationExpiresAt === undefined
        ? {}
        : {
            remainingAuthorizationSeconds: authorizationExpiresAt - now
          }),
      requestOptions: mergedOptions,
      routeMaxValiditySeconds: serverConfig?.max_validity_sec,
      routePolicy
    })
    const created = mergedOptions.created ?? now
    const expires = Math.min(
      mergedOptions.expires ?? created + posture.ttlSeconds,
      created + posture.ttlSeconds,
      authorizationExpiresAt ?? Number.POSITIVE_INFINITY
    )
    return {
      options: applyRouteRequirements({
        ...mergedOptions,
        binding: posture.binding,
        components: posture.components,
        contentDigest: posture.contentDigest,
        created,
        expires,
        nonce: posture.replay === "replayable" ? null : nonce,
        replayable: posture.replay === "replayable",
        ttlSeconds: posture.ttlSeconds
      }),
      retryable: posture.replay === "replayable" && byPreference
    }
  }

  const signRequestBound: SignerClient["signRequest"] = async (
    input: RequestInfo,
    initOrOpts?: RequestInit | SignOptions,
    opts?: SignOptions
  ) => {
    const { init, opts: callOpts } = splitInitAndOpts(initOrOpts, opts)
    const request = new Request(input, init)
    return signRequest(request, signer, resolveOpts(callOpts, request).options)
  }

  const fetchBound: SignerClient["fetch"] = async (
    input: RequestInfo,
    initOrOpts?: RequestInit | FetchOptions,
    opts?: FetchOptions
  ) => {
    const { init, opts: callOpts } = splitInitAndOpts<FetchOptions>(
      initOrOpts,
      opts
    )
    const copyRequest = await bufferRequest(toRequest(input, init))
    return fetchWithNonceRetry({
      sign: async (forceNonce) => {
        const request = copyRequest()
        const { options, retryable } = resolveOpts(
          callOpts,
          request,
          forceNonce
        )
        return {
          request: await signRequest(request, signer, options),
          retryable
        }
      },
      fetch: callOpts?.fetch ?? baseSignOpts.fetch
    })
  }

  return {
    signRequest: signRequestBound,
    signedFetch: fetchBound,
    fetch: fetchBound,
    setServerConfig(origin: string, config: DiscoveryDocument | null) {
      const normalizedOrigin = normalizeServerConfigOrigin(origin)
      if (config === null) {
        serverConfigs.delete(normalizedOrigin)
      } else {
        serverConfigs.set(normalizedOrigin, config)
      }
    }
  }
}

import type {
  Address,
  ComponentIdentifier,
  CoveredComponent,
  Hex,
  SfBareItem
} from "./core"
import type { DiscoveryDocument } from "./discovery"
import type { AuthorizationPolicy } from "./policy"

export type BindingMode = "request-bound" | "class-bound"
export type ReplayMode = "non-replayable" | "replayable"
export type ContentDigestMode = "auto" | "recompute" | "require" | "off"

export type SignOptions = {
  /** Signature label.
   * @default "request" */
  label?: string
  /** Which request components to cover.
   * @default "request-bound" */
  binding?: BindingMode

  /** Unix time in seconds when the signature becomes valid. Defaults to the current time. */
  created?: number
  /** Unix expiry time in seconds. Defaults to the creation time plus the TTL. */
  expires?: number
  /** Lifetime in seconds when expires is omitted.
   * @default 60 */
  ttlSeconds?: number

  /**
   * A nonce makes the request Non-Replayable. `null` explicitly omits it,
   * like `replayable: true`.
   */
  nonce?: string | (() => Promise<string>) | null
  /**
   * `false` signs with a nonce (generated unless one is given), even when the
   * client prefers nonce-less; `true` omits it, like `nonce: null`. Either
   * value contradicted by `nonce` in the same options throws INVALID_OPTIONS;
   * a per-call value overrides the client's.
   */
  replayable?: boolean

  /** How to handle Content-Digest on a request with a body.
   * @default "auto" */
  contentDigest?: ContentDigestMode
  /** Additional components to cover, or the selected components for a class-bound signature. */
  components?: CoveredComponent[]

  /**
   * Headers the request is sent with that its signer can't set: a browser
   * sets `Origin` itself and drops one a page gives. Each is covered at this
   * value, and the signed request comes back without it.
   */
  transportHeaders?: Readonly<Record<string, string>>

  /** Preserve the exact covered-component order selected from Accept-Signature. */
  exactComponents?: boolean
}

export interface EthHttpSigner {
  /** Address to put in keyid and to authenticate as (EOA or SCA). */
  address: Address
  chainId: number
  /**
   * Sign RFC9421 signature base bytes as an Ethereum message (EIP-191).
   * Return signature bytes as hex (may be 65 bytes for EOA, arbitrary length for SCA-style signatures).
   */
  signMessage: (message: Uint8Array) => Promise<Hex>
}

export type SignatureParams = {
  created: number
  expires: number
  keyid: string
  nonce?: string
  tag?: string
}

export type ParsedSignatureParams = SignatureParams & {
  /** RFC 9421 parameter retained so the ERC profile can reject it explicitly. */
  alg?: SfBareItem
}

export type SelectedSignature = {
  label: string
  components: ComponentIdentifier[]
  params: {
    keyid: string
    created: number
    expires: number
    nonce?: string
    tag?: string
    alg?: SfBareItem
  }
  signatureParamsValue: string
  sigB64?: string
}

export type ParsedSignatureInputMember = {
  label: string
  components: ComponentIdentifier[]
  params: ParsedSignatureParams
  signatureParamsValue: string // canonical Inner List value after "label="
}

/**
 * Options for `createSignerClient`.
 *
 * Extends `SignOptions` with:
 * - `preferReplayable` — client *preference* for replayable signatures (default `false`).
 * - `serverConfigs` — per-origin server configs from `/.well-known/erc8128`.
 *
 * When `preferReplayable` is `false` (default) **and** no class-bound components
 * are configured, every signature is non-replayable + request-bound — the safest
 * posture. A server config for the request's origin still sets the route's
 * required components, content digest and maximum validity.
 */
export type SignerClientOptions = SignOptions & {
  /**
   * Immutable authorization constraints. Per-call options and discovered
   * route policies can tighten, but never weaken, this policy.
   */
  authorizationPolicy?: AuthorizationPolicy
  /** Unix timestamp after which the authorization itself is invalid. */
  authorizationExpiresAt?: number
  fetch?: typeof fetch
  /**
   * Per-origin server configurations from `/.well-known/erc8128`.
   * Keyed by origin (e.g. `"https://api.example.com"`).
   *
   * When a request's origin matches a key, the client adapts signing per-request:
   * - `preferReplayable` is gated by the server's per-route policy.
   * - `minComponents` is merged with the route's `classBoundPolicies`.
   * - `binding` is derived automatically (class-bound when replayable + minComponents).
   *
   * Can be updated after creation via `client.setServerConfig(origin, config)`.
   */
  serverConfigs?: Record<string, DiscoveryDocument>
  /**
   * Whether the client prefers replayable (nonce-less) signatures.
   * When `true`, a request is signed nonce-less **only if** the matched route
   * policy accepts one (`nonce: "optional"` or `"unsupported"`), or when no
   * server config exists for the request's origin, in which case it is valid
   * for at most 60 seconds. With `authorizationPolicy`, a route that allows
   * replayable requests is required.
   *
   * `fetch` and `signedFetch` resend a request signed nonce-less by this
   * preference once, signed again with a nonce, when the verifier's 401 says
   * a nonce is required (see `isNonceRequiredRefusal`). An explicit
   * `nonce: null` or `replayable: true` is never retried.
   * @default false
   */
  preferReplayable?: boolean
}

/** Per-call options for `signedFetch` / `fetch`. */
export type FetchOptions = SignOptions & { fetch?: typeof fetch }

export type SignerClient = {
  /** Signs only; a request signed here and sent by the caller is never retried. */
  signRequest: {
    (input: RequestInfo, opts?: SignOptions): Promise<Request>
    (
      input: RequestInfo,
      init: RequestInit | undefined,
      opts?: SignOptions
    ): Promise<Request>
  }
  /**
   * Signs and sends the request. A request signed nonce-less by
   * `preferReplayable` is resent once with a nonce on a nonce-required 401.
   */
  signedFetch: {
    (input: RequestInfo, opts?: FetchOptions): Promise<Response>
    (
      input: RequestInfo,
      init: RequestInit | undefined,
      opts?: FetchOptions
    ): Promise<Response>
  }
  /** Same as `signedFetch`. */
  fetch: {
    (input: RequestInfo, opts?: FetchOptions): Promise<Response>
    (
      input: RequestInfo,
      init: RequestInit | undefined,
      opts?: FetchOptions
    ): Promise<Response>
  }
  /**
   * Set or remove the server config for a given origin.
   * Pass `null` to remove a previously set config.
   *
   * @example
   * // After fetching /.well-known/erc8128 from the target server:
   * client.setServerConfig("https://api.example.com", config)
   *
   * // Remove config (reverts to client-preference-only posture for this origin):
   * client.setServerConfig("https://api.example.com", null)
   */
  setServerConfig: (origin: string, config: DiscoveryDocument | null) => void
}

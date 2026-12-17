/* eslint-disable no-control-regex */

import { getDelegateId } from "./lib/delegation/delegateProfile"
import { TAG_DELEGATED, TAG_REQUEST } from "./lib/delegation/delegationField"
import { Erc8128Error } from "./lib/Erc8128Error"
import {
  includesComponent,
  normalizeComponentIdentifier,
  serializeComponentIdentifier
} from "./lib/engine/componentIdentifier"
import { setContentDigestHeader } from "./lib/engine/contentDigest"
import { createSignatureBaseMinimal } from "./lib/engine/createSignatureBase"
import {
  appendDictionaryMember,
  assertSignatureParamsForSerialization,
  resolveComponents,
  serializeSignatureHeader,
  serializeSignatureInputHeader,
  serializeSignatureParamsInnerList
} from "./lib/engine/serializations"
import {
  allocateSignatureLabel,
  collectSignatureLabels
} from "./lib/engine/signatureLabels"
import { invokeFetch } from "./lib/invokeFetch"
import { formatKeyId } from "./lib/keyId"
import { resolveNonce } from "./lib/nonce"
import { readReplayIntent } from "./lib/replayable"
import {
  base64Encode,
  hexToBytes,
  isEthHttpSigner,
  readBodyBytes,
  sanitizeUrl,
  toRequest,
  unixNow
} from "./lib/utilities"
import type {
  DelegatedHttpSigner,
  EthHttpSigner,
  FetchOptions,
  SignatureParams,
  SignOptions
} from "./types"

const SIGNATURE_TAG = Symbol("ERC-8128 signature tag")
type InternalSignOptions = SignOptions & {
  [SIGNATURE_TAG]?: typeof TAG_REQUEST | typeof TAG_DELEGATED
}

/**
 *   Minimal ERC-8128 signing
 * - Fetch-first: works in browsers, workers, Node 18+.
 * - Minimal RFC 9421 engine: message to sign is an ERFC9421 compliant signature base.
 * - Minimal Structured Fields serialization: enough to serialize Signature-Input + Signature for one label.
 *
 *   IMPORTANT:
 * - This is "signing side" only. Verification is not included here.
 * - For Request-Bound with body: we compute Content-Digest using SHA-256 and include it when required.
 * - SHA-256 requires WebCrypto (crypto.subtle) or Node 'node:crypto'. The library will throw CRYPTO_UNAVAILABLE if neither is available.
 */

/** Return a new signed request with Signature-Input, Signature and, when needed, Content-Digest. */
export async function signRequest(
  input: RequestInfo,
  signer: EthHttpSigner,
  opts?: SignOptions
): Promise<Request>
export async function signRequest(
  input: RequestInfo,
  init: RequestInit | undefined,
  signer: EthHttpSigner,
  opts?: SignOptions
): Promise<Request>
export async function signRequest(
  input: RequestInfo,
  initOrSigner: RequestInit | EthHttpSigner | undefined,
  signerOrOpts?: EthHttpSigner | SignOptions,
  opts?: SignOptions
): Promise<Request> {
  let init: RequestInit | undefined
  let signer: EthHttpSigner
  let signOpts: SignOptions | undefined

  if (isEthHttpSigner(initOrSigner)) {
    signer = initOrSigner
    signOpts = signerOrOpts as SignOptions | undefined
  } else {
    init = initOrSigner
    signer = signerOrOpts as EthHttpSigner
    signOpts = opts
  }

  const resolvedOpts = (signOpts ?? {}) as InternalSignOptions
  return signPreparedRequest(toRequest(input, init), signer, resolvedOpts)
}

async function signPreparedRequest(
  request: Request,
  signer: DelegatedHttpSigner,
  resolvedOpts: InternalSignOptions,
  preparedBodyBytes?: Uint8Array
): Promise<Request> {
  const bodyBytes =
    preparedBodyBytes ??
    (request.body === null ? new Uint8Array() : await readBodyBytes(request))
  // The headers are passed so Bun keeps a Content-Type it derives from the body.
  const bufferedRequest =
    request.body === null
      ? request
      : new Request(request, {
          body: toArrayBuffer(bodyBytes),
          headers: request.headers
        })

  const existingLabels = collectSignatureLabels(
    bufferedRequest.headers.get("signature-input"),
    bufferedRequest.headers.get("signature")
  )
  const requestedLabel = resolvedOpts.label ?? "request"
  if (resolvedOpts.exactComponents && existingLabels.has(requestedLabel)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "The Accept-Signature label is already present on the request."
    )
  }
  const label = resolvedOpts.exactComponents
    ? requestedLabel
    : allocateSignatureLabel(requestedLabel, existingLabels)
  const binding = resolvedOpts.binding ?? "request-bound"
  const digestMode = resolvedOpts.contentDigest ?? "auto"

  const now = unixNow()
  const created = resolvedOpts.created ?? now
  const ttl = resolvedOpts.ttlSeconds ?? 60
  const expires = resolvedOpts.expires ?? created + ttl

  const nonce =
    readReplayIntent(resolvedOpts) === "nonce-less"
      ? undefined
      : await resolveNonce(resolvedOpts)

  const keyid =
    "delegateProfile" in signer
      ? getDelegateId(signer)
      : formatKeyId(signer.chainId, signer.address)
  const url = sanitizeUrl(bufferedRequest.url)
  const hasQuery = url.search.length > 0
  const hasBody = bodyBytes.length > 0

  let components = resolvedOpts.exactComponents
    ? resolveExactComponents(resolvedOpts.components)
    : resolveComponents({
        binding,
        hasQuery,
        hasBody,
        providedComponents: resolvedOpts.components
      })

  const transportHeaders = Object.entries(resolvedOpts.transportHeaders ?? {})
  for (const [name] of transportHeaders) {
    const component = name.toLowerCase()
    if (
      !resolvedOpts.exactComponents &&
      !includesComponent(components, component)
    )
      components.push({ name: component })
  }

  if (
    bufferedRequest.headers.has("content-type") &&
    !includesComponent(components, "content-type")
  ) {
    if (resolvedOpts.exactComponents) {
      throw new Erc8128Error(
        "INVALID_OPTIONS",
        "Accept-Signature omitted the received Content-Type field."
      )
    }
    components.push({ name: "content-type" })
  }
  if (
    bufferedRequest.headers.has("content-digest") &&
    !includesComponent(components, "content-digest")
  ) {
    if (resolvedOpts.exactComponents) {
      throw new Erc8128Error(
        "INVALID_OPTIONS",
        "Accept-Signature omitted the received Content-Digest field."
      )
    }
    components.push({ name: "content-digest" })
  }

  let signedRequest = bufferedRequest

  // Set content-digest header if required by components
  if (includesComponent(components, "content-digest")) {
    signedRequest = await setContentDigestHeader(
      signedRequest,
      digestMode,
      bodyBytes
    )
  } else if (hasBody) {
    if (resolvedOpts.exactComponents) {
      throw new Erc8128Error(
        "INVALID_OPTIONS",
        "Accept-Signature omitted Content-Digest for a request with content."
      )
    }
    // Every signed request with content carries and covers its digest.
    components = [...components, { name: "content-digest" }]
    signedRequest = await setContentDigestHeader(
      signedRequest,
      digestMode,
      bodyBytes
    )
  }

  const params: SignatureParams = {
    created,
    expires,
    keyid,
    tag: resolvedOpts[SIGNATURE_TAG] ?? TAG_REQUEST,
    ...(nonce === undefined ? {} : { nonce })
  }

  assertSignatureParamsForSerialization(params)

  const signatureParamsValue = serializeSignatureParamsInnerList(
    components,
    params
  )
  const signatureInputHeader = serializeSignatureInputHeader(
    label,
    signatureParamsValue
  )

  // `Headers` of their own: a `Request` drops those only a transport may set.
  const sentHeaders = new Headers(signedRequest.headers)
  for (const [name, value] of transportHeaders) sentHeaders.set(name, value)
  const M = createSignatureBaseMinimal({
    request: {
      headers: sentHeaders,
      method: signedRequest.method,
      url: signedRequest.url
    },
    components,
    signatureParamsValue
  })

  const sigBytes =
    "delegateProfile" in signer
      ? await signer.sign(M)
      : hexToBytes(await signer.signMessage(M))
  if (sigBytes.length === 0)
    throw new Erc8128Error(
      "UNSUPPORTED_REQUEST",
      "Signer returned an empty signature."
    )

  const sigB64 = base64Encode(sigBytes)
  const signatureHeader = serializeSignatureHeader(label, sigB64)

  const headers = new Headers(signedRequest.headers)
  const combinedSignatureInput = appendDictionaryMember(
    headers.get("Signature-Input"),
    signatureInputHeader
  )
  const combinedSignature = appendDictionaryMember(
    headers.get("Signature"),
    signatureHeader
  )
  headers.set("Signature-Input", combinedSignatureInput)
  headers.set("Signature", combinedSignature)

  return new Request(signedRequest, { headers })
}

function resolveExactComponents(
  components: SignOptions["components"]
): ReturnType<typeof resolveComponents> {
  if (components === undefined || components.length === 0) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Accept-Signature must select at least one covered component."
    )
  }
  const normalized = components.map(normalizeComponentIdentifier)
  if (
    new Set(normalized.map(serializeComponentIdentifier)).size !==
    normalized.length
  ) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Accept-Signature covered components must not repeat."
    )
  }
  return normalized
}

/** Internal delegated profile entrypoint; intentionally absent from package exports. */
export function signDelegatedRequest(
  input: RequestInfo,
  signer: DelegatedHttpSigner,
  options?: SignOptions
): Promise<Request> {
  const internalOptions: InternalSignOptions = {
    ...options,
    [SIGNATURE_TAG]: TAG_DELEGATED
  }
  return signPreparedRequest(toRequest(input), signer, internalOptions)
}

/** Sign the request and send it with the supplied fetch implementation or the global fetch. */
export async function signedFetch(
  input: RequestInfo,
  signer: EthHttpSigner,
  opts?: FetchOptions
): Promise<Response>
export async function signedFetch(
  input: RequestInfo,
  init: RequestInit | undefined,
  signer: EthHttpSigner,
  opts?: FetchOptions
): Promise<Response>
export async function signedFetch(
  input: RequestInfo,
  initOrSigner: RequestInit | EthHttpSigner | undefined,
  signerOrOpts?: EthHttpSigner | FetchOptions,
  opts?: FetchOptions
): Promise<Response> {
  let init: RequestInit | undefined
  let signer: EthHttpSigner
  let resolvedOpts: FetchOptions | undefined

  if (isEthHttpSigner(initOrSigner)) {
    signer = initOrSigner
    resolvedOpts = signerOrOpts as FetchOptions | undefined
  } else {
    init = initOrSigner
    signer = signerOrOpts as EthHttpSigner
    resolvedOpts = opts
  }

  const signed = await signPreparedRequest(
    toRequest(input, init),
    signer,
    resolvedOpts ?? {}
  )
  return invokeFetch(resolvedOpts?.fetch, signed)
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return new Uint8Array(bytes).buffer
}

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
  SignatureParams,
  SignOptions
} from "./types"

const SIGNATURE_TAG = Symbol("ERC-8128 signature tag")
type InternalSignOptions = SignOptions & {
  [SIGNATURE_TAG]?: typeof TAG_REQUEST | typeof TAG_DELEGATED
}
type FetchSignOptions = SignOptions & { fetch?: typeof fetch }
type SignOptionsResolver = (
  request: Request
) => FetchSignOptions | Promise<FetchSignOptions | undefined> | undefined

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

/**
 * Sign a fetch Request (or RequestInfo+RequestInit) and return a NEW Request with:
 * - Signature-Input
 * - Signature
 * - Content-Digest (if required)
 */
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
  const bufferedRequest =
    request.body === null
      ? request
      : new Request(request, { body: toArrayBuffer(bodyBytes) })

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
    resolvedOpts.nonce === null ? undefined : await resolveNonce(resolvedOpts)

  const keyid =
    "delegateProfile" in signer
      ? getDelegateId(signer)
      : formatKeyId(signer.chainId, signer.address)
  // ERC-8395: `mode` does not apply to registered-algorithm delegate keys.
  const accountMode =
    "delegateProfile" in signer
      ? undefined
      : (resolvedOpts.accountMode ?? signer.accountMode)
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
    ...(nonce === undefined ? {} : { nonce }),
    ...(accountMode === "eoa" ? { mode: "eoa" as const } : {})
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

  const M = createSignatureBaseMinimal({
    request: signedRequest,
    components,
    signatureParamsValue
  })

  const sigBytes =
    "delegateProfile" in signer
      ? await signer.sign(M)
      : hexToBytes(await signer.signMessage(M))
  if (sigBytes.length === 0 || sigBytes.length > 8_192)
    throw new Erc8128Error(
      "UNSUPPORTED_REQUEST",
      "Signer returned a signature outside the supported size."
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
  if (
    new TextEncoder().encode(combinedSignatureInput).length > 16_384 ||
    new TextEncoder().encode(combinedSignature).length > 16_384
  ) {
    throw new Erc8128Error(
      "UNSUPPORTED_REQUEST",
      "Signature fields exceed the supported size."
    )
  }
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

export async function signedFetch(
  input: RequestInfo,
  signer: EthHttpSigner,
  opts?: FetchSignOptions
): Promise<Response>
export async function signedFetch(
  input: RequestInfo,
  init: RequestInit | undefined,
  signer: EthHttpSigner,
  opts?: FetchSignOptions
): Promise<Response>
export async function signedFetch(
  input: RequestInfo,
  initOrSigner: RequestInit | EthHttpSigner | undefined,
  signerOrOpts?: EthHttpSigner | FetchSignOptions,
  opts?: FetchSignOptions
): Promise<Response> {
  let init: RequestInit | undefined
  let signer: EthHttpSigner
  let resolvedOpts: FetchSignOptions | undefined

  if (isEthHttpSigner(initOrSigner)) {
    signer = initOrSigner
    resolvedOpts = signerOrOpts as FetchSignOptions | undefined
  } else {
    init = initOrSigner
    signer = signerOrOpts as EthHttpSigner
    resolvedOpts = opts
  }

  return signedFetchWithOptionsResolver(input, init, signer, () => resolvedOpts)
}

/** Internal route-aware entrypoint used by createSignerClient. */
export async function signedFetchWithOptionsResolver(
  input: RequestInfo,
  init: RequestInit | undefined,
  signer: EthHttpSigner,
  resolveOptions: SignOptionsResolver
): Promise<Response> {
  const request = toRequest(input, init)
  const resolvedOptions = (await resolveOptions(request)) ?? {}
  const signed = await signPreparedRequest(request, signer, resolvedOptions)
  return invokeFetch(resolvedOptions.fetch, signed)
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return new Uint8Array(bytes).buffer
}

import { parseAcceptSignatureHeader } from "./acceptSignature"
import { findErc8128Challenge, parseErc8128Challenge } from "./challenge"
import { TAG_DELEGATED, TAG_REQUEST } from "./delegation/delegationField"
import { parseSignatureInputHeader } from "./engine/createSignatureInput"
import { invokeFetch } from "./invokeFetch"
import { readBodyBytes } from "./utilities"

const nonceRequiredReasons = new Set([
  "nonce_required",
  "replayable_not_allowed",
  "delegation_nonce_required"
])

/**
 * Whether `response` refuses `signedRequest`, signed without a nonce, only
 * because it lacks one. The `ERC8128` challenge's `error` decides; without a
 * reason, every `Accept-Signature` member for the request's tag must require
 * a nonce. Verifiers refuse for these reasons before any handler runs, so
 * the same request signed again with a nonce is safe to resend.
 */
export function isNonceRequiredRefusal(
  response: Response,
  signedRequest: Request
): boolean {
  if (response.status !== 401 || response.redirected) return false
  let tags: Set<string>
  try {
    const members = parseSignatureInputHeader(
      signedRequest.headers.get("signature-input") ?? ""
    ).filter(
      ({ params }) => params.tag === TAG_REQUEST || params.tag === TAG_DELEGATED
    )
    if (
      members.length === 0 ||
      members.some(({ params }) => params.nonce !== undefined)
    ) {
      return false
    }
    tags = new Set(members.map(({ params }) => params.tag as string))
  } catch {
    return false
  }
  const challengeValue = response.headers.get("www-authenticate")
  const challenge =
    challengeValue === null ? null : parseErc8128Challenge(challengeValue)
  if (challenge?.error !== undefined) {
    return nonceRequiredReasons.has(challenge.error)
  }
  // A challenge that does not parse states something this client cannot read.
  if (
    challenge === null &&
    challengeValue !== null &&
    findErc8128Challenge(challengeValue) !== -1
  ) {
    return false
  }
  const acceptSignature = response.headers.get("accept-signature")
  if (acceptSignature === null) return false
  try {
    const offers = parseAcceptSignatureHeader(acceptSignature).filter(
      ({ tag }) => tags.has(tag)
    )
    return (
      offers.length > 0 &&
      offers.every(
        ({ nonce, requiredParams }) =>
          nonce !== undefined || requiredParams.includes("nonce")
      )
    )
  } catch {
    return false
  }
}

/** Reads the request's content once; each call returns a fresh copy to sign and send. */
export async function bufferRequest(request: Request): Promise<() => Request> {
  if (request.body === null) return () => new Request(request)
  const bytes = await readBodyBytes(request)
  // Bun adds a body's own Content-Type lazily, so a copy given only the bytes loses it.
  const headers = new Headers(request.headers)
  return () =>
    new Request(request, { body: new Uint8Array(bytes).buffer, headers })
}

/**
 * Sends `sign(false)`; when it is retryable and refused for lacking a nonce,
 * cancels that response and sends `sign(true)` once. Redirect responses are
 * returned as they are.
 */
export async function fetchWithNonceRetry(args: {
  sign: (
    forceNonce: boolean
  ) => Promise<{ request: Request; retryable: boolean }>
  fetch: typeof fetch | undefined
}): Promise<Response> {
  const first = await args.sign(false)
  const response = await invokeFetch(args.fetch, first.request)
  if (!first.retryable || !isNonceRequiredRefusal(response, first.request)) {
    return response
  }
  // Not awaited: a teed body (Next's fetch keeps a copy) finishes cancelling
  // only once both copies are released.
  response.body?.cancel().catch(() => {})
  first.request.signal.throwIfAborted()
  const retry = await args.sign(true)
  return invokeFetch(args.fetch, retry.request)
}

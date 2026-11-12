import type { Hex, VerifyResult } from "../types"
import { hashEthereumMessage } from "./ecdsa"
import { bytesToHex } from "./utilities"

/**
 * The hash `H` of a signature base (ERC-8128 §3.4.3). It identifies the signed
 * message, so per-signature invalidation keyed by it covers every signature
 * encoding that verifies over that message, for every signing key type.
 */
export const getMessageHash = (signatureBase: Uint8Array): Hex =>
  bytesToHex(hashEthereumMessage(signatureBase)) as Hex

/** What an invalidation request asks for: exactly one mechanism. */
export type InvalidationRequestContent =
  | { notBefore: number; messageHash?: undefined }
  | { messageHash: Hex; notBefore?: undefined }

/** The writes an invalidation endpoint performs; implement at least one. */
export type InvalidationHandlers = {
  /**
   * Not-before: set the `keyid`'s timestamp to `notBefore` unless the stored
   * one is already equal or later. The comparison and the write are one
   * atomic step, shared by every verifier instance.
   */
  raiseNotBefore?: (keyid: string, notBefore: number) => void | Promise<void>
  /** Per-signature: record the signature of `keyid` whose hash is `messageHash` as invalidated. */
  invalidate?: (keyid: string, messageHash: Hex) => void | Promise<void>
}

export type InvalidationOutcome =
  /** The invalidation is recorded. */
  | { status: 200; applied: InvalidationRequestContent }
  /** 400: the content does not conform. 422: the mechanism is not implemented here. */
  | { status: 400 | 422 }
  /** The request's signature is not Request-Bound. */
  | { status: 401; reason: "insufficient_coverage" }

const messageHashPattern = /^0x[0-9a-f]{64}$/

/**
 * Parse the content of an invalidation request (ERC-8128 §5.2.1): a JSON
 * object with exactly one member, `not_before` or `message_hash`. Returns
 * null for content that does not conform.
 */
export function parseInvalidationRequestContent(
  content: string | Uint8Array,
  limits: { now: number; clockSkewSec: number }
): InvalidationRequestContent | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(
      typeof content === "string"
        ? content
        : new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
            content
          )
    )
  } catch {
    return null
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return null
  }
  const entries = Object.entries(parsed)
  if (entries.length !== 1) return null
  const [name, value] = entries[0] as [string, unknown]
  if (name === "not_before") {
    // No later than the verifier's skew-adjusted clock, so that a request
    // cannot invalidate signatures created after it.
    return typeof value === "number" &&
      Number.isSafeInteger(value) &&
      value >= 0 &&
      value <= limits.now + limits.clockSkewSec
      ? { notBefore: value }
      : null
  }
  if (name === "message_hash") {
    return typeof value === "string" && messageHashPattern.test(value)
      ? { messageHash: value as Hex }
      : null
  }
  return null
}

/**
 * Apply an invalidation request (ERC-8128 §5.2.1) that `verifyRequest` has
 * authenticated. It affects only signatures with the `keyid` of the signature
 * that authenticated it, and that signature must be Request-Bound: the
 * content selects what is invalidated.
 *
 * Returns the response status. Nothing is written unless it is 200. An
 * invalidation is never reversed, and repeating a request changes nothing.
 */
export async function applyInvalidationRequest(
  args: {
    /** The successful verification of the invalidation request. */
    result: Extract<VerifyResult, { ok: true }>
    /** The request's content, as received. */
    content: string | Uint8Array
    /** The request's `Content-Type`; when given, it must be `application/json`. */
    contentType?: string | null
    /** Unix seconds; defaults to the current time. */
    now?: number
    /** Allowed clock skew in seconds (default 30). */
    clockSkewSec?: number
  } & InvalidationHandlers
): Promise<InvalidationOutcome> {
  if (args.result.binding !== "request-bound") {
    return { status: 401, reason: "insufficient_coverage" }
  }
  if (
    args.contentType !== undefined &&
    args.contentType?.split(";")[0]?.trim().toLowerCase() !== "application/json"
  ) {
    return { status: 400 }
  }
  const content = parseInvalidationRequestContent(args.content, {
    now: args.now ?? Math.floor(Date.now() / 1_000),
    clockSkewSec: args.clockSkewSec ?? 30
  })
  if (content === null) return { status: 400 }
  const keyid = args.result.params.keyid
  if (content.notBefore !== undefined) {
    if (args.raiseNotBefore === undefined) return { status: 422 }
    await args.raiseNotBefore(keyid, content.notBefore)
    return { status: 200, applied: content }
  }
  if (args.invalidate === undefined) return { status: 422 }
  await args.invalidate(keyid, content.messageHash)
  return { status: 200, applied: content }
}

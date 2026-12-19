import type { Hex } from "./core"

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

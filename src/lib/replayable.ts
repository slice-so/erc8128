import type { RoutePolicy, SignOptions } from "../types"
import { Erc8128Error } from "./Erc8128Error"

/**
 * Longest validity window, in seconds, of a Replayable signature that is
 * invalidated by expiration alone: accepting it needs no early invalidation,
 * and none is consulted (ERC-8128 §5.2).
 */
export const SHORT_REPLAYABLE_MAX_VALIDITY_SEC = 60

/** Whether a route's policy accepts a Replayable (nonce-less) signature. */
export const acceptsReplayable = (policy?: Pick<RoutePolicy, "nonce">) =>
  policy?.nonce === "optional" || policy?.nonce === "unsupported"

/** Whether a Replayable signature's window needs early invalidation. */
export const requiresReplayableInvalidation = (params: {
  created?: number
  expires?: number
}) =>
  typeof params.created !== "number" ||
  typeof params.expires !== "number" ||
  params.expires - params.created > SHORT_REPLAYABLE_MAX_VALIDITY_SEC

/** What one options object explicitly asks for; undefined when it says nothing. */
export type ReplayIntent = "nonce-less" | "nonce" | undefined

export const readReplayIntent = (
  options?: Pick<SignOptions, "nonce" | "replayable">
): ReplayIntent => {
  const hasNonce = options?.nonce !== undefined && options.nonce !== null
  if (
    (options?.replayable === true && hasNonce) ||
    (options?.replayable === false && options.nonce === null)
  ) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "replayable contradicts the nonce option."
    )
  }
  if (options?.replayable === true || options?.nonce === null)
    return "nonce-less"
  if (options?.replayable === false || hasNonce) return "nonce"
  return undefined
}

/**
 * The replay decision both signer clients make. The per-call intent wins over
 * the client's; with neither, `preferReplayable` is a preference. A document
 * that does not allow the route gives a nonce. On a route whose document
 * accepts Replayable signatures only, a request that does not ask for a
 * nonce is signed without one.
 */
export const resolveReplay = (args: {
  call: ReplayIntent
  client: ReplayIntent
  preferReplayable: boolean
  documentPresent: boolean
  routeAllowsReplayable: boolean
  /** The route's document accepts Replayable signatures only. */
  routeRejectsNonce?: boolean
}): { nonceLess: boolean; byPreference: boolean } => {
  const intent = args.call ?? args.client
  if (args.routeRejectsNonce === true && intent !== "nonce") {
    return { nonceLess: true, byPreference: intent === undefined }
  }
  const byPreference = intent === undefined && args.preferReplayable
  if (intent !== "nonce-less" && !byPreference) {
    return { nonceLess: false, byPreference: false }
  }
  if (args.documentPresent && !args.routeAllowsReplayable) {
    return { nonceLess: false, byPreference }
  }
  return { nonceLess: true, byPreference }
}

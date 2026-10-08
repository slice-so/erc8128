/**
 * Longest validity window, in seconds, of a Replayable signature that is
 * invalidated by expiration alone: accepting it needs no early invalidation,
 * and none is consulted (ERC-8128 §5.2).
 */
export const SHORT_REPLAYABLE_MAX_VALIDITY_SEC = 60

/** Whether a Replayable signature's window needs early invalidation. */
export const requiresReplayableInvalidation = (params: {
  created?: number
  expires?: number
}) =>
  typeof params.created !== "number" ||
  typeof params.expires !== "number" ||
  params.expires - params.created > SHORT_REPLAYABLE_MAX_VALIDITY_SEC

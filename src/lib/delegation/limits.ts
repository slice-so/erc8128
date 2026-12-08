/** Audience entries in a grant, and its required components. */
export const MAX_DELEGATION_ARRAY_ENTRIES = 32
/** Scope tokens in one grant, across its Audience entries. */
export const MAX_DELEGATION_SCOPE_TOKENS = 128
/** Route-required scopes in an authority challenge or discovery route policy. */
export const MAX_AUTHORITY_SCOPES = 32
/**
 * Largest configurable chain depth, in links. ERC-8395 lets a deployment
 * document any positive maximum; this implementation supports 1 through 32
 * and rejects a larger configuration instead of capping it.
 */
export const MAX_DELEGATION_CHAIN_DEPTH = 32
export const MAX_DELEGATION_STRING_BYTES = 256
/** ERC-8395's bound on a registered delegate's JWK: an ML-DSA-87 key is about 3.5 KiB. */
export const MAX_DELEGATION_JWK_BYTES = 4_096
export const ZERO_DELEGATION_PARENT =
  "0x0000000000000000000000000000000000000000000000000000000000000000"

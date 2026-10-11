export const MAX_DELEGATION_FIELD_BYTES = 16_384
export const MAX_DELEGATION_LINK_BYTES = 8_192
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
export const MAX_DELEGATION_JWK_BYTES = 2_048
export const ZERO_DELEGATION_PARENT =
  "0x0000000000000000000000000000000000000000000000000000000000000000"

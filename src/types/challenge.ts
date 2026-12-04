import type { VerifyFailReason } from "./verifying"

/** Recoverable validity, authority and chain constraints carried by ERC8128. */
export type Erc8128Challenge = {
  error?: VerifyFailReason
  scopes?: string[]
  audience?: string
  /** ERC-8128 `max_validity_sec`: the longest request validity window the route accepts. */
  maxValiditySeconds?: number
  /** ERC-8395 `max_grant_validity_sec`: the longest Effective Grant Window the route accepts. */
  maxGrantValiditySeconds?: number
  maxDepth?: number
  supportedChains?: number[]
}

import type { VerifyFailReason } from "./verifying"

/** Recoverable authority and chain constraints carried by ERC8128. */
export type Erc8128Challenge = {
  error?: VerifyFailReason
  permissions?: string[]
  audience?: string
  maxValiditySeconds?: number
  maxDepth?: number
  supportedChains?: number[]
}

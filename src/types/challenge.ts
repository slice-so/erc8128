import type { VerifyFailReason } from "./verifying"

export type AccountVerificationPosture = "eoa-only" | "universal"

/** Recoverable authority and account constraints carried by ERC8128. */
export type Erc8128Challenge = {
  error?: VerifyFailReason
  permissions?: string[]
  audience?: string
  maxValiditySeconds?: number
  maxDepth?: number
  supportedChains?: number[]
  accountVerification?: AccountVerificationPosture
}

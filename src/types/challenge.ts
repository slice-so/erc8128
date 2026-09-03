import type { VerifyFailReason } from "./verifying"

export type AccountVerificationPosture = "eoa-only" | "universal"

/** Recoverable authority and account constraints carried by eth-http-sig. */
export type EthHttpSigChallenge = {
  error: VerifyFailReason
  permissions?: string[]
  audience?: string
  maxValiditySeconds?: number
  maxDepth?: number
  supportedChains?: number[]
  accountVerification?: AccountVerificationPosture
}

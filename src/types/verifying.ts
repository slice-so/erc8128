import type {
  Address,
  ComponentIdentifier,
  CoveredComponent,
  Hex
} from "./core"
import type { VerifyPolicy } from "./policy"
import type {
  BindingMode,
  ContentDigestMode,
  ReplayMode,
  SelectedSignature,
  SignatureParams
} from "./signing"

export type VerifyMessageArgs = {
  address: Address
  chainId: number
  message: { raw: Hex }
  signature: Hex
}

export type VerifyMessageFn = (
  args: VerifyMessageArgs
) => boolean | "unavailable" | Promise<boolean | "unavailable">

export type VerifyDigestArgs = Omit<VerifyMessageArgs, "message"> & {
  digest: Hex
}

export type VerifyDigestFn = (
  args: VerifyDigestArgs
) => boolean | "unavailable" | Promise<boolean | "unavailable">

/**
 * Account code returned by an RPC classifier. `undefined` is viem's normal
 * representation of an `eth_getCode` `0x` response; `unavailable` is an
 * explicit classification failure.
 */
export type AccountCodeResult = Hex | undefined | "unavailable"

export type GetAccountCodeFn = (
  account: Pick<VerifyMessageArgs, "address" | "chainId">
) => AccountCodeResult | Promise<AccountCodeResult>

export type VerifySmartAccountFn = (
  args: VerifyMessageArgs & {
    accountType: "counterfactual" | "deployed"
    digest: Hex
  }
) => boolean | "unavailable" | Promise<boolean | "unavailable">

export type SetHeadersFn = (name: string, value: string) => void

export interface NonceStore {
  /**
   * Atomic consume: returns true if newly stored (i.e. not seen), false if already exists.
   * ttlSeconds: how long the nonce should remain reserved.
   */
  consume(key: string, ttlSeconds: number): Promise<boolean>
}

export type VerifyRequestArgs = {
  request: Request
  verifyMessage: VerifyMessageFn
  verifyDigest?: VerifyDigestFn
  /**
   * Replay state for Non-Replayable signatures. A verifier whose every route
   * takes Replayable signatures only (`nonce: "unsupported"`) keeps none.
   */
  nonceStore?: NonceStore
  policy?: VerifyPolicy
  setHeaders?: SetHeadersFn
}

export type VerifyResult =
  | {
      ok: true
      principal: { address: Address; chainId: number }
      signer: { address: Address; chainId: number }
      delegated: false
      label: string
      components: ComponentIdentifier[]
      params: SignatureParams
      replay: ReplayMode
      binding: BindingMode
      /**
       * The principal's own signature and the signature base it signed,
       * for an application that tells which of the Account's keys signed
       * (an ERC-1271 Account's signature carries its own encoding).
       */
      signature: Hex
      signatureBase: Uint8Array
    }
  | {
      ok: true
      principal: { address: Address; chainId: number }
      signer: { address: Address; chainId: number } | { keyid: string }
      delegated: true
      delegationIds: Hex[]
      label: string
      components: ComponentIdentifier[]
      params: SignatureParams
      replay: ReplayMode
      binding: BindingMode
    }
  | {
      ok: false
      reason: VerifyFailReason
      detail?: string
      /**
       * With `request_validity_too_long`: the longest window the route
       * accepts for a signature with the rejected one's replay posture.
       */
      maxValiditySec?: number
    }

export type VerifyFailReason =
  | "request_too_large"
  | "signature_missing"
  | "no_acceptable_signature"
  | "signature_input_invalid"
  | "signature_too_large"
  | "invalid_keyid"
  | "unsupported_chain"
  | "invalid_time"
  | "request_not_yet_valid"
  | "request_expired"
  | "request_validity_too_long"
  | "invalid_nonce"
  | "insufficient_coverage"
  | "content_digest_required"
  | "bad_content_digest"
  | "nonce_required"
  | "nonce_not_supported"
  | "nonce_reused"
  | "signature_invalidated"
  | "unsupported_algorithm"
  | "bad_signature"
  | "signature_verification_unavailable"
  | "principal_not_allowed"
  | "unsupported_delegation"
  | "unsupported_delegate_profile"
  | "bad_delegation_field"
  | "delegation_too_large"
  | "delegation_not_covered"
  | "delegate_mismatch"
  | "delegation_chain_too_long"
  | "delegation_chain_discontinuous"
  | "delegation_attenuation_violation"
  | "grant_expired"
  | "grant_not_yet_valid"
  | "grant_validity_too_long"
  | "request_outside_grant_window"
  | "bad_grant_signature"
  | "audience_mismatch"
  | "delegation_request_validity_exceeded"
  | "delegation_components_unsupported"
  | "delegation_components_uncovered"
  | "unsupported_scopes"
  | "insufficient_scope"
  | "grant_verification_unavailable"
  | "authorization_revoked"
  | "authorization_epoch_mismatch"
  | "revocation_unavailable"

export type VerifyCandidate<Key = string> = {
  candidate: SelectedSignature
  key: Key
}

export type Attempt<Key = string> = {
  candidate: VerifyCandidate<Key>
  kind: "request-bound" | "class-bound"
  policyLength: number
}

export type NoncePlan = {
  replayKey: string | null
  replayStore: NonceStore | null
  replayTtlSeconds: number
}

export type VerifierClientVerifyRequestArgs = {
  request: Request
  policy?: VerifyPolicy
  setHeaders?: SetHeadersFn
}

export type CreateVerifierClientArgs = {
  verifyMessage: VerifyMessageFn
  verifyDigest?: VerifyDigestFn
  nonceStore?: NonceStore
  defaults?: VerifyPolicy
}

export type VerifierClient = {
  verifyRequest: (
    args: VerifierClientVerifyRequestArgs
  ) => Promise<VerifyResult>
}

export type ResolvedPosture = {
  binding: BindingMode | undefined
  replay: ReplayMode
  components: CoveredComponent[] | undefined
  contentDigest: ContentDigestMode | undefined
  defaultTtlSeconds: number
  maximumTtlSeconds: number
}

export type RedisNonceStoreClient = {
  setIfNotExists: (key: string, ttlSeconds: number) => Promise<boolean>
}

export type UniqueInsertNonceStoreClient = {
  insertUnique: (key: string, expiresAt: Date) => Promise<boolean>
}

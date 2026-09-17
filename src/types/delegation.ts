import type {
  Address,
  ComponentIdentifier,
  CoveredComponent,
  Hex
} from "./core"
import type { EthHttpSigner, SignerClientOptions } from "./signing"

export type DelegationAudiencePolicy = {
  /** Permit canonical HTTP loopback origins for explicit local development. */
  allowLoopbackAudiences?: boolean
}

export type AccountIdentity = { chainId: number; address: Address }

/** The exact EIP-712 Delegation value defined by the delegated extension. */
export type Delegation = {
  issuer: string
  delegate: string
  audiences: string[]
  id: Hex
  epoch: number
  validAfter: number
  validUntil: number
  maxRequestValiditySeconds: number
  remainingDelegations: number
  delegateProfile: string
  requireNonReplayable: boolean
  requiredComponents: string[]
  permissions: string[]
  parentGrantHash: Hex
}

/** One signed EIP-712 grant, embedded as one deterministic-CBOR link. */
export type DelegationLink = {
  grant: Delegation
  signature: Hex
}

export type DelegationChain = {
  links: DelegationLink[]
}

export type DelegationGrantBuildArgs = DelegationAudiencePolicy & {
  issuer: AccountIdentity | string
  delegate: AccountIdentity | string
  /** Required for grants issued by a JWK delegate; inherited from its parent. */
  revocationAccount?: AccountIdentity
  audiences: readonly string[]
  id: Hex | Uint8Array
  epoch: number
  validAfter?: number
  validUntil: number
  maxRequestValiditySeconds: number
  remainingDelegations: number
  delegateProfile: string
  requireNonReplayable: boolean
  requiredComponents?: readonly CoveredComponent[]
  permissions?: readonly string[]
  parentGrantHash?: Hex
}

export type DelegationTypedData = {
  domain: {
    name: "ERC-8128 Delegation"
    version: "1"
    chainId: number
    verifyingContract: Address
  }
  types: {
    Delegation: readonly [
      { readonly name: "issuer"; readonly type: "string" },
      { readonly name: "delegate"; readonly type: "string" },
      { readonly name: "audiences"; readonly type: "string[]" },
      { readonly name: "id"; readonly type: "bytes32" },
      { readonly name: "epoch"; readonly type: "uint64" },
      { readonly name: "validAfter"; readonly type: "uint64" },
      { readonly name: "validUntil"; readonly type: "uint64" },
      {
        readonly name: "maxRequestValiditySeconds"
        readonly type: "uint32"
      },
      { readonly name: "remainingDelegations"; readonly type: "uint32" },
      { readonly name: "delegateProfile"; readonly type: "string" },
      { readonly name: "requireNonReplayable"; readonly type: "bool" },
      { readonly name: "requiredComponents"; readonly type: "string[]" },
      { readonly name: "permissions"; readonly type: "string[]" },
      { readonly name: "parentGrantHash"; readonly type: "bytes32" }
    ]
  }
  primaryType: "Delegation"
  message: Omit<Delegation, "epoch" | "validAfter" | "validUntil"> & {
    epoch: bigint
    validAfter: bigint
    validUntil: bigint
  }
}

export type PreparedDelegationGrant = {
  grant: Delegation
  digest: Hex
  typedData: DelegationTypedData
  revocationAccount?: AccountIdentity
}

export type DelegationStatusContext = {
  link: DelegationLink
  request: Request
  revocationAccount: AccountIdentity
  registryHandle: Hex
}

export type DelegationStatus =
  | "valid"
  | "revoked"
  | "epoch-mismatch"
  | "unavailable"

export type DelegationStatusVerifier = (
  contexts: readonly DelegationStatusContext[]
) => readonly DelegationStatus[] | Promise<readonly DelegationStatus[]>

/** Positive grant-proof cache keyed by the grant digest and signature bytes. */
export interface DelegationGrantCache {
  /** Return true only while the entry's absolute expiry has not passed. */
  get(key: string): true | undefined | Promise<true | undefined>
  /** Store a positive proof until the absolute Unix timestamp `expiresAt`. */
  set(key: string, expiresAt: number): void | Promise<void>
}

export type DelegationPolicy = {
  /** Local application constraints checked per candidate before cryptography; no I/O or mutation. */
  validateChain?: (
    chain: DelegationChain
  ) =>
    | "bad_delegation_field"
    | "unsupported_delegation"
    | "unsupported_delegate_profile"
    | "principal_not_allowed"
    | undefined
  /** Allowed registered profiles; defaults to implementation support, or [] to require Ethereum delegates. */
  registeredDelegateProfiles?: readonly RegisteredDelegateSigner["delegateProfile"][]
  allowLoopbackAudiences?: boolean
  grantCache?: DelegationGrantCache
  /** Finite non-negative proof-cache TTL (default 60 seconds; 0 disables it). */
  grantCacheTtlSec?: number
  maxChainDepth?: number
  /** Optional finite non-negative cap on each grant validity window. */
  maxGrantValiditySec?: number
  requiredPermissions?: readonly string[]
  permissionsSupported?: boolean
  verifyStatuses: DelegationStatusVerifier
}

export type DelegatedSignerClientOptions = Omit<
  SignerClientOptions,
  "authorizationPolicy" | "authorizationExpiresAt"
> &
  DelegationAudiencePolicy

export type DelegationSigner =
  | (AccountIdentity & {
      signTypedData: (typedData: DelegationTypedData) => Promise<Hex>
    })
  | RegisteredDelegateSigner

export type SignDelegationGrantArgs = DelegationGrantBuildArgs & {
  signer: DelegationSigner
}

export type PerCallApprovalGrantArgs = Omit<
  DelegationGrantBuildArgs,
  | "id"
  | "parentGrantHash"
  | "permissions"
  | "requiredComponents"
  | "requireNonReplayable"
> & {
  proposalHash: Hex
  permission: string
  parentGrantHash?: Hex
  requiredComponents?: readonly CoveredComponent[]
}

export type ParsedDelegationField = {
  chain: DelegationChain
  fieldValue: string
}

export type ResolvedDelegationChain = ParsedDelegationField & {
  effectiveAudiences: string[]
  effectiveRequiredComponents: ComponentIdentifier[]
  effectiveMaxRequestValiditySeconds: number
  effectiveRequireNonReplayable: boolean
  effectivePermissions: string[]
}

/** A grant-bound public JWK signer applying the registered algorithm to bytes. */
export type RegisteredDelegateSigner = {
  delegateProfile: "ecdsa-p256-sha256"
  delegate: string
  sign: (message: Uint8Array) => Promise<Uint8Array>
}

export type DelegatedHttpSigner = EthHttpSigner | RegisteredDelegateSigner

export type DelegationRevocation = {
  revocationAccount: AccountIdentity
  registryHandle: Hex
}

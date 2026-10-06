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

/** One `audiencePermissions` entry: the tokens a grant confers at one Audience. */
export type AudiencePermission = {
  /** A canonical origin; unique among its grant's entries. */
  audience: string
  /** RFC 9651 Tokens granted at `audience` only; may be empty. */
  permissions: string[]
}

/** The exact EIP-712 Delegation value defined by the delegated extension. */
export type Delegation = {
  issuer: string
  delegate: string
  /** Non-empty; the grant's Audiences are its entries' audiences. */
  audiencePermissions: AudiencePermission[]
  id: Hex
  epoch: number
  validAfter: number
  validUntil: number
  maxRequestValiditySeconds: number
  remainingDelegations: number
  delegateProfile: string
  requireNonReplayable: boolean
  requiredComponents: string[]
  parentGrantHash: Hex
}

/** A grant and the chain its EIP-712 domain names: everything its digest binds. */
export type UnsignedDelegationLink = {
  grant: Delegation
  /**
   * The signing chain ID: the chain the issuer signed on, present only when it
   * isn't the Revocation Account's chain, which the domain uses otherwise. It
   * selects the domain and nothing else; it carries no authority.
   */
  signingChainId?: number
}

/** One signed EIP-712 grant, embedded as one deterministic-CBOR link. */
export type DelegationLink = UnsignedDelegationLink & {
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
  /**
   * The chain the issuer signs on, which the grant's EIP-712 domain names.
   * Omitted, or equal to the Revocation Account's chain, the grant uses that
   * chain and its link carries no signing chain ID.
   */
  signingChainId?: number
  /**
   * Each Audience with the tokens granted there. Built in canonical order:
   * entries by Audience and tokens ascending, duplicate tokens removed.
   */
  audiencePermissions: readonly {
    readonly audience: string
    readonly permissions: readonly string[]
  }[]
  id: Hex | Uint8Array
  epoch: number
  validAfter?: number
  validUntil: number
  maxRequestValiditySeconds: number
  remainingDelegations: number
  delegateProfile: string
  requireNonReplayable: boolean
  requiredComponents?: readonly CoveredComponent[]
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
      {
        readonly name: "audiencePermissions"
        readonly type: "AudiencePermission[]"
      },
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
      { readonly name: "parentGrantHash"; readonly type: "bytes32" }
    ]
    AudiencePermission: readonly [
      { readonly name: "audience"; readonly type: "string" },
      { readonly name: "permissions"; readonly type: "string[]" }
    ]
  }
  primaryType: "Delegation"
  message: Omit<Delegation, "epoch" | "validAfter" | "validUntil"> & {
    epoch: bigint
    validAfter: bigint
    validUntil: bigint
  }
}

export type PreparedDelegationGrant = UnsignedDelegationLink & {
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
  /**
   * Local application constraints checked per candidate before cryptography;
   * no I/O or mutation. Every candidate of one request receives the same
   * resolution object, already decoded, validated and hashed, so its result
   * may be memoized by identity.
   */
  validateChain?: (
    resolution: DelegationFieldResolution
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
  /**
   * Maximum Delegation Chain depth in links: an integer from 1 through 32
   * (default 4). A larger value makes the policy invalid rather than capped.
   */
  maxChainDepth?: number
  /** Optional finite non-negative cap on each grant validity window. */
  maxGrantValiditySec?: number
  requiredPermissions?: readonly string[]
  /** `false` refuses, with `unsupported_permissions`, chains granting tokens at the request origin. */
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

export type ParsedDelegationField = {
  chain: DelegationChain
  fieldValue: string
}

/** A child's parent grant and its Delegate ID, which becomes the child issuer. */
export type DecodedDelegationParent = {
  grant: Delegation
  delegateId: string
}

export type ResolvedDelegationChain = ParsedDelegationField & {
  /** The leaf's entry audiences. */
  effectiveAudiences: string[]
  effectiveRequiredComponents: ComponentIdentifier[]
  effectiveMaxRequestValiditySeconds: number
  effectiveRequireNonReplayable: boolean
  /** The leaf's entries; read one origin's tokens with `getAudiencePermissions`. */
  effectiveAudiencePermissions: AudiencePermission[]
  /**
   * Each link's EIP-712 grant digest in its own domain, root to leaf: its
   * signing chain ID's, or its Revocation Account's chain's.
   */
  grantDigests: Hex[]
  /** Each link's Revocation Account and registry handle, root to leaf. */
  revocations: DelegationRevocation[]
}

/** A verified-path resolution: per-link data reused by every proof and status check. */
export type DelegationFieldResolution = {
  chain: ResolvedDelegationChain
  /** Each link's Delegate ID, root to leaf. */
  delegateIds: string[]
  /** Each link's 66-byte EIP-712 signing input `B`, root to leaf. */
  proofMessages: Uint8Array[]
  /** Each link's received deterministic-CBOR size in bytes, root to leaf. */
  linkSizes: number[]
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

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

/** One `audienceScopes` entry: the tokens a grant confers at one Audience. */
export type AudienceScope = {
  /** A canonical origin; unique among its grant's entries. */
  audience: string
  /** RFC 9651 Tokens granted at `audience` only; may be empty. */
  scopes: string[]
}

/** The exact EIP-712 Delegation value defined by the delegated extension. */
export type Delegation = {
  issuer: string
  delegate: string
  /** Non-empty; the grant's Audiences are its entries' audiences. */
  audienceScopes: AudienceScope[]
  id: Hex
  epoch: number
  validAfter: number
  validUntil: number
  maxRequestValiditySeconds: number
  remainingDelegations: number
  delegateProfile: string
  requiredComponents: string[]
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
  /**
   * Each Audience with the tokens granted there. Built in canonical order:
   * entries by Audience and tokens ascending, duplicate tokens removed.
   */
  audienceScopes: readonly {
    readonly audience: string
    readonly scopes: readonly string[]
  }[]
  id: Hex | Uint8Array
  epoch: number
  validAfter?: number
  validUntil: number
  maxRequestValiditySeconds: number
  remainingDelegations: number
  delegateProfile: string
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
        readonly name: "audienceScopes"
        readonly type: "AudienceScope[]"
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
      { readonly name: "requiredComponents"; readonly type: "string[]" },
      { readonly name: "parentGrantHash"; readonly type: "bytes32" }
    ]
    AudienceScope: readonly [
      { readonly name: "audience"; readonly type: "string" },
      { readonly name: "scopes"; readonly type: "string[]" }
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
  /**
   * Local application constraints checked per candidate before cryptography;
   * no I/O. Every candidate, and every later request sending the same field
   * value, receives the same frozen resolution object, decoded, validated and
   * hashed once per instance, so its result may be memoized by identity.
   */
  validateChain?: (
    resolution: DelegationFieldResolution
  ) =>
    | "bad_delegation_field"
    | "delegation_too_large"
    | "unsupported_delegation"
    | "unsupported_delegate_profile"
    | "principal_not_allowed"
    | undefined
  /** Allowed registered profiles; defaults to implementation support, or [] to require Ethereum delegates. */
  registeredDelegateProfiles?: readonly RegisteredDelegateSigner["delegateProfile"][]
  allowLoopbackAudiences?: boolean
  grantCache?: DelegationGrantCache
  /**
   * Finite non-negative TTL for root and `erc8128` proof results, which
   * reflect the issuer's code and state (default 60 seconds). Document a
   * larger value as a client-visible bound (ERC-8395 §4.2). Proofs by
   * registered algorithms are kept until the grant ends. 0 disables the cache.
   */
  grantCacheTtlSec?: number
  /**
   * Maximum Delegation Chain depth in links: an integer from 1 through 32
   * (default 4). A larger value makes the policy invalid rather than capped.
   */
  maxChainDepth?: number
  /** Optional finite non-negative cap on each grant validity window. */
  maxGrantValiditySec?: number
  /** `false` refuses, with `unsupported_scopes`, chains granting tokens at the request origin. */
  scopesSupported?: boolean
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
  /** The leaf's entries; read one origin's tokens with `getAudienceScopes`. */
  effectiveAudienceScopes: AudienceScope[]
  /** Each link's EIP-712 grant digest in its Revocation Account's domain, root to leaf. */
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

/** ML-DSA delegate profiles: RFC 9964's JWS algorithms, whose requests omit `alg`. */
export type MlDsaDelegateProfile = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87"

/**
 * An ML-DSA signing key to keep, such as in IndexedDB: a non-extractable
 * WebCrypto key where the runtime implements ML-DSA, else its 32-byte seed.
 */
export type MlDsaSigningKey = {
  delegateProfile: MlDsaDelegateProfile
  /** The key's canonical public JWK. */
  delegate: string
  key: CryptoKey | Uint8Array
}

/** How `createMlDsaDelegateSigner` signs with a seed where WebCrypto has no ML-DSA. */
export type MlDsaSignerOptions = {
  /**
   * Starts a module worker that runs `serveMlDsaSigner`: the seed signs
   * there, off the page's main thread. Without it, it signs on the thread
   * that asks.
   */
  worker?: () => Worker
}

/** A request `serveMlDsaSigner` answers: `message` signed by `seed`'s key. */
export type MlDsaWorkerRequest = {
  id: number
  delegateProfile: MlDsaDelegateProfile
  seed: Uint8Array
  message: Uint8Array
}

/** The worker's answer: the signature, or that it couldn't sign. */
export type MlDsaWorkerReply =
  | { id: number; signature: Uint8Array }
  | { id: number; failed: true }

/** A grant-bound public JWK signer applying the registered algorithm to bytes. */
export type RegisteredDelegateSigner = {
  delegateProfile: "ecdsa-p256-sha256" | MlDsaDelegateProfile
  delegate: string
  sign: (message: Uint8Array) => Promise<Uint8Array>
}

export type DelegatedHttpSigner = EthHttpSigner | RegisteredDelegateSigner

export type DelegationRevocation = {
  revocationAccount: AccountIdentity
  registryHandle: Hex
}

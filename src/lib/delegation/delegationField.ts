import { keccak_256 } from "@noble/hashes/sha3.js"
import type {
  AccountIdentity,
  AudiencePermission,
  ComponentIdentifier,
  DecodedDelegationParent,
  Delegation,
  DelegationAudiencePolicy,
  DelegationChain,
  DelegationLink,
  DelegationTypedData,
  Hex,
  ParsedDelegationField,
  SfDictionary,
  UnsignedDelegationLink
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import {
  normalizeComponentIdentifier,
  serializeComponentIdentifier
} from "../engine/componentIdentifier"
import {
  parseSfDictionary,
  parseSfInnerList,
  serializeSfDictionary,
  sfBinary
} from "../engine/structuredFields"
import { formatKeyId, isJwkThumbprintId, parseKeyId } from "../keyId"
import { bytesToHex, hexToBytes } from "../utilities"
import { decodeDelegationLinkCbor, encodeDelegationLinkCbor } from "./cbor"
import {
  computeDelegateId,
  getDelegateId,
  isEthereumDelegateProfile,
  validateDelegateProfile
} from "./delegateProfile"
import {
  MAX_DELEGATION_ARRAY_ENTRIES,
  MAX_DELEGATION_CHAIN_DEPTH,
  MAX_DELEGATION_FIELD_BYTES,
  MAX_DELEGATION_JWK_BYTES,
  MAX_DELEGATION_LINK_BYTES,
  MAX_DELEGATION_PERMISSION_TOKENS,
  MAX_DELEGATION_STRING_BYTES,
  ZERO_DELEGATION_PARENT
} from "./limits"
import { DELEGATION_VERIFIER_ADDRESS } from "./verifier"

const sfTokenPattern = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]{0,255}$/

export const DELEGATION_FIELD_NAME = "erc-8128-delegation"
export const DELEGATION_COMPONENT = {
  name: DELEGATION_FIELD_NAME,
  params: { sf: true }
} as const satisfies ComponentIdentifier
export const TAG_REQUEST = "erc8128"
export const TAG_DELEGATED = "erc8128-delegated"

export const DELEGATION_TYPE_STRING =
  "Delegation(string issuer,string delegate,AudiencePermission[] audiencePermissions,bytes32 id,uint64 epoch,uint64 validAfter,uint64 validUntil,uint32 maxRequestValiditySeconds,uint32 remainingDelegations,string delegateProfile,bool requireNonReplayable,string[] requiredComponents,bytes32 parentGrantHash)AudiencePermission(string audience,string[] permissions)"

export const DELEGATION_TYPES = {
  Delegation: [
    { name: "issuer", type: "string" },
    { name: "delegate", type: "string" },
    { name: "audiencePermissions", type: "AudiencePermission[]" },
    { name: "id", type: "bytes32" },
    { name: "epoch", type: "uint64" },
    { name: "validAfter", type: "uint64" },
    { name: "validUntil", type: "uint64" },
    { name: "maxRequestValiditySeconds", type: "uint32" },
    { name: "remainingDelegations", type: "uint32" },
    { name: "delegateProfile", type: "string" },
    { name: "requireNonReplayable", type: "bool" },
    { name: "requiredComponents", type: "string[]" },
    { name: "parentGrantHash", type: "bytes32" }
  ],
  AudiencePermission: [
    { name: "audience", type: "string" },
    { name: "permissions", type: "string[]" }
  ]
} as const

const encoder = new TextEncoder()
const keccakUtf8 = (value: string) => keccak_256(encoder.encode(value))

// EIP-712 encoding of the fixed Delegation type, as DelegationVerifier.sol
// computes it: every grant member is one 32-byte word.
const DELEGATION_TYPE_HASH = keccakUtf8(DELEGATION_TYPE_STRING)
const AUDIENCE_PERMISSION_TYPE_HASH = keccakUtf8(
  "AudiencePermission(string audience,string[] permissions)"
)
const DOMAIN_TYPE_HASH = keccakUtf8(
  "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
const DOMAIN_NAME_HASH = keccakUtf8("ERC-8128 Delegation")
const DOMAIN_VERSION_HASH = keccakUtf8("1")
const VERIFYING_CONTRACT = hexToBytes(DELEGATION_VERIFIER_ADDRESS)
/** Domain separators by chain ID; chain IDs come from untrusted grants. */
const MAX_CACHED_DOMAIN_SEPARATORS = 64
const domainSeparators = new Map<number, Uint8Array>()

/**
 * The typed data a link's issuer signs. `revocationAccount` is required for a
 * JWK-issued grant, which inherits it from its parent.
 */
export function getDelegationTypedData(
  link: UnsignedDelegationLink,
  revocationAccount?: AccountIdentity
): DelegationTypedData {
  const { grant } = link
  return {
    domain: {
      name: "ERC-8128 Delegation",
      version: "1",
      chainId: delegationDomainChainId(link, revocationAccount),
      verifyingContract: DELEGATION_VERIFIER_ADDRESS
    },
    types: DELEGATION_TYPES,
    primaryType: "Delegation",
    message: {
      ...grant,
      epoch: BigInt(grant.epoch),
      validAfter: BigInt(grant.validAfter),
      validUntil: BigInt(grant.validUntil)
    }
  }
}

/**
 * A grant's EIP-712 digest: its identifier in a child's `parentGrantHash`, a
 * JWK child's registry handle and the proof cache. The domain chain comes from
 * the link, its signing chain ID or else its Revocation Account's chain, so
 * every grant digest is computed here. `revocationAccount` is required for a
 * JWK-issued grant, which inherits it from its parent.
 */
export function hashDelegationLink(
  link: UnsignedDelegationLink,
  revocationAccount?: AccountIdentity
): Hex {
  validateDelegationStructure(link.grant)
  return bytesToHex(
    keccak_256(computeDelegationProofMessage(link, revocationAccount))
  )
}

/** EIP-712 signing input B; registered algorithms hash these 66 bytes themselves. */
export function getDelegationProofMessage(
  link: UnsignedDelegationLink,
  revocationAccount?: AccountIdentity
): Uint8Array {
  validateDelegationStructure(link.grant)
  return computeDelegationProofMessage(link, revocationAccount)
}

/**
 * `0x19 || 0x01 || domainSeparator || hashStruct(grant)` for a link whose grant
 * was already validated; its keccak256 is the grant digest.
 */
export function computeDelegationProofMessage(
  link: UnsignedDelegationLink,
  revocationAccount: AccountIdentity | undefined,
  hashText: (value: string) => Uint8Array = keccakUtf8
): Uint8Array {
  const message = new Uint8Array(66)
  message[0] = 0x19
  message[1] = 0x01
  message.set(
    domainSeparator(delegationDomainChainId(link, revocationAccount)),
    2
  )
  message.set(hashDelegationStruct(link.grant, hashText), 34)
  return message
}

/**
 * keccak256 of UTF-8 text, memoized across one chain's grants, which repeat
 * accounts, Audiences, tokens, profiles, and components.
 */
export function createTextHasher(): (value: string) => Uint8Array {
  const hashes = new Map<string, Uint8Array>()
  return (value) => {
    let hash = hashes.get(value)
    if (hash === undefined) {
      hash = keccakUtf8(value)
      hashes.set(value, hash)
    }
    return hash
  }
}

/** EIP-712 `hashStruct` of a Delegation, without structural validation. */
export function hashDelegationStruct(
  grant: Delegation,
  hashText: (value: string) => Uint8Array = keccakUtf8
): Uint8Array {
  const words = new Uint8Array(14 * 32)
  words.set(DELEGATION_TYPE_HASH, 0)
  words.set(hashText(grant.issuer), 32)
  words.set(hashText(grant.delegate), 64)
  words.set(hashAudiencePermissions(grant.audiencePermissions, hashText), 96)
  words.set(hexToBytes(grant.id), 128)
  writeWord(words, 160, grant.epoch)
  writeWord(words, 192, grant.validAfter)
  writeWord(words, 224, grant.validUntil)
  writeWord(words, 256, grant.maxRequestValiditySeconds)
  writeWord(words, 288, grant.remainingDelegations)
  words.set(hashText(grant.delegateProfile), 320)
  writeWord(words, 352, grant.requireNonReplayable ? 1 : 0)
  words.set(hashStrings(grant.requiredComponents, hashText), 384)
  words.set(hexToBytes(grant.parentGrantHash), 416)
  return keccak_256(words)
}

function hashAudiencePermissions(
  entries: readonly AudiencePermission[],
  hashText: (value: string) => Uint8Array
): Uint8Array {
  const words = new Uint8Array(entries.length * 32)
  const entry = new Uint8Array(96)
  entry.set(AUDIENCE_PERMISSION_TYPE_HASH, 0)
  for (const [index, { audience, permissions }] of entries.entries()) {
    entry.set(hashText(audience), 32)
    entry.set(hashStrings(permissions, hashText), 64)
    words.set(keccak_256(entry), index * 32)
  }
  return keccak_256(words)
}

function hashStrings(
  values: readonly string[],
  hashText: (value: string) => Uint8Array
): Uint8Array {
  const words = new Uint8Array(values.length * 32)
  for (const [index, value] of values.entries()) {
    words.set(hashText(value), index * 32)
  }
  return keccak_256(words)
}

function domainSeparator(chainId: number): Uint8Array {
  const cached = domainSeparators.get(chainId)
  if (cached !== undefined) return cached
  const words = new Uint8Array(5 * 32)
  words.set(DOMAIN_TYPE_HASH, 0)
  words.set(DOMAIN_NAME_HASH, 32)
  words.set(DOMAIN_VERSION_HASH, 64)
  writeWord(words, 96, chainId)
  words.set(VERIFYING_CONTRACT, 140)
  const separator = keccak_256(words)
  if (domainSeparators.size < MAX_CACHED_DOMAIN_SEPARATORS) {
    domainSeparators.set(chainId, separator)
  }
  return separator
}

/** Big-endian non-negative safe integer in the 32-byte word at `offset`. */
function writeWord(target: Uint8Array, offset: number, value: number): void {
  let remaining = value
  for (let index = offset + 31; remaining > 0; index -= 1) {
    target[index] = remaining % 256
    remaining = Math.floor(remaining / 256)
  }
}

/**
 * The chain a link's EIP-712 domain names: its signing chain ID, or else its
 * Revocation Account's chain. The domain is the only use of a signing chain ID,
 * which carries no authority; one equal to that chain is non-canonical.
 */
function delegationDomainChainId(
  link: UnsignedDelegationLink,
  revocationAccount: AccountIdentity | undefined
): number {
  const account = resolveRevocationAccount(link.grant, revocationAccount)
  const { signingChainId } = link
  if (signingChainId === undefined) return account.chainId
  assertInteger(signingChainId, "signingChainId", 1, Number.MAX_SAFE_INTEGER)
  if (signingChainId === account.chainId) {
    throw parseError(
      "signingChainId must be omitted for the Revocation Account's chain."
    )
  }
  return signingChainId
}

/** The Ethereum Account controlling a grant's registry status. */
function resolveRevocationAccount(
  grant: Delegation,
  revocationAccount: AccountIdentity | undefined
): AccountIdentity {
  if (revocationAccount !== undefined)
    formatKeyId(revocationAccount.chainId, revocationAccount.address)
  const issuer = parseKeyId(grant.issuer) ?? revocationAccount
  if (issuer === undefined)
    throw parseError(
      "JWK-issued grants require their inherited Revocation Account."
    )
  if (
    revocationAccount !== undefined &&
    (issuer.chainId !== revocationAccount.chainId ||
      issuer.address.toLowerCase() !== revocationAccount.address.toLowerCase())
  )
    throw parseError("Revocation Account does not match the Ethereum issuer.")
  return issuer
}

/**
 * `revocationAccount` is required for a JWK-issued link carrying a signing
 * chain ID, which must differ from the chain it inherits.
 */
export function encodeDelegationLink(
  link: DelegationLink,
  parent?: Delegation,
  revocationAccount?: AccountIdentity
): Uint8Array {
  validateDelegationStructure(link.grant)
  if (
    parent === undefined &&
    link.grant.parentGrantHash === ZERO_DELEGATION_PARENT
  )
    requireCanonicalIdentity(link.grant.issuer, "issuer")
  if (link.signingChainId !== undefined)
    delegationDomainChainId(link, revocationAccount)
  const signature = hexToBytes(link.signature)
  if (signature.length === 0) throw invalid("Delegation proof is empty.")
  return encodeDelegationLinkCbor(link, parent)
}

/**
 * `revocationAccount` is required for a JWK-issued link carrying a signing
 * chain ID, which must differ from the chain it inherits.
 */
export function decodeDelegationLink(
  bytes: Uint8Array,
  parent?: Delegation,
  revocationAccount?: AccountIdentity
): DelegationLink {
  if (bytes.length > MAX_DELEGATION_LINK_BYTES)
    throw tooLarge("Delegation Link is too large.")
  return decodeValidatedLink(
    bytes,
    parent === undefined
      ? undefined
      : { grant: parent, delegateId: getDelegateId(parent) },
    revocationAccount
  )
}

/** Validates the decoded grant once; the canonical re-encode only compares bytes. */
function decodeValidatedLink(
  bytes: Uint8Array,
  parent: DecodedDelegationParent | undefined,
  revocationAccount: AccountIdentity | undefined
): DelegationLink {
  if (bytes.length > MAX_DELEGATION_LINK_BYTES)
    throw tooLarge("Delegation Link is too large.")
  const link = decodeDelegationLinkCbor(bytes, parent)
  if (parent === undefined)
    requireCanonicalIdentity(link.grant.issuer, "issuer")
  validateDelegationStructure(link.grant)
  if (link.signingChainId !== undefined)
    delegationDomainChainId(link, revocationAccount)
  if (!equalBytes(encodeDelegationLinkCbor(link, parent?.grant), bytes)) {
    throw parseError("Delegation Link CBOR is not canonical.")
  }
  return link
}

/** The Revocation Account a JWK-issued child inherits; undefined otherwise. */
function inheritedRevocationAccount(
  parent: Delegation | undefined,
  parentRevocationAccount: AccountIdentity | undefined
): AccountIdentity | undefined {
  return parent === undefined ||
    isEthereumDelegateProfile(parent.delegateProfile)
    ? undefined
    : parentRevocationAccount
}

export function formatDelegationField(chain: DelegationChain): string {
  if (chain.links.length === 0) throw invalid("Delegation Chain is empty.")
  assertDelegationChainDepth(chain.links.length, MAX_DELEGATION_CHAIN_DEPTH)
  const dictionary: SfDictionary = {}
  let revocationAccount: AccountIdentity | undefined
  for (const [index, link] of chain.links.entries()) {
    const parent = chain.links[index - 1]?.grant
    const inherited = inheritedRevocationAccount(parent, revocationAccount)
    dictionary[`g${index}`] = {
      value: sfBinary(encodeDelegationLink(link, parent, inherited))
    }
    revocationAccount = parseKeyId(link.grant.issuer) ?? inherited
  }
  const fieldValue = serializeSfDictionary(dictionary)
  if (encoder.encode(fieldValue).length > MAX_DELEGATION_FIELD_BYTES) {
    throw tooLarge("Delegation field is too large.")
  }
  return fieldValue
}

/**
 * Parse an ERC-8128-Delegation field. A field with more links than
 * `maximumDepth` (at most 32) fails with DELEGATION_CHAIN_TOO_LONG before any
 * link is decoded.
 */
export function parseDelegationField(
  fieldValue: string,
  policy: DelegationAudiencePolicy = {},
  maximumDepth = MAX_DELEGATION_CHAIN_DEPTH
): ParsedDelegationField {
  return {
    chain: {
      links: decodeDelegationField(fieldValue, policy, maximumDepth).links
    },
    fieldValue
  }
}

/**
 * Decoded links with each link's Delegate ID and received canonical CBOR
 * size, each grant validated once.
 */
export function decodeDelegationField(
  fieldValue: string,
  policy: DelegationAudiencePolicy,
  maximumDepth: number
): { links: DelegationLink[]; delegateIds: string[]; linkSizes: number[] } {
  if (encoder.encode(fieldValue).length > MAX_DELEGATION_FIELD_BYTES) {
    throw tooLarge("Delegation field is too large.")
  }
  let dictionary: SfDictionary
  try {
    dictionary = parseSfDictionary(fieldValue)
  } catch (error) {
    // The Structured Field parser stops after 64 members, more than any
    // supported depth.
    if (error instanceof Erc8128Error && error.code === "LIMIT_EXCEEDED") {
      throw chainTooLong()
    }
    if (error instanceof Erc8128Error) throw error
    throw parseError("Delegation field is malformed.")
  }
  const entries = Object.entries(dictionary)
  if (entries.length === 0) throw parseError("Delegation field is empty.")
  assertDelegationChainDepth(entries.length, maximumDepth)
  const links: DelegationLink[] = []
  const delegateIds: string[] = []
  const linkSizes: number[] = []
  let parent: DecodedDelegationParent | undefined
  let revocationAccount: AccountIdentity | undefined
  for (const [index, [key, member]] of entries.entries()) {
    if (key !== `g${index}`) {
      throw parseError("Delegation links must be consecutive and ordered.")
    }
    if (
      !("value" in member) ||
      typeof member.value !== "object" ||
      member.value.type !== "binary" ||
      Object.keys(member.params ?? {}).length !== 0
    ) {
      throw parseError("Delegation links must be bare Byte Sequences.")
    }
    const inherited = inheritedRevocationAccount(
      parent?.grant,
      revocationAccount
    )
    const link = decodeValidatedLink(member.value.value, parent, inherited)
    validateDelegationAudiences(link.grant, policy)
    const delegateId = computeDelegateId(link.grant)
    links.push(link)
    delegateIds.push(delegateId)
    linkSizes.push(member.value.value.length)
    parent = { grant: link.grant, delegateId }
    revocationAccount = parseKeyId(link.grant.issuer) ?? inherited
  }
  return { links, delegateIds, linkSizes }
}

/**
 * Fails closed with DELEGATION_CHAIN_TOO_LONG for more links than
 * `maximumDepth`, or for a depth limit outside 1 through 32.
 */
export function assertDelegationChainDepth(
  links: number,
  maximumDepth: number
): void {
  if (
    !Number.isSafeInteger(maximumDepth) ||
    maximumDepth <= 0 ||
    maximumDepth > MAX_DELEGATION_CHAIN_DEPTH
  ) {
    throw new Erc8128Error(
      "DELEGATION_CHAIN_TOO_LONG",
      `Delegation Chain depth limit must be an integer from 1 through ${MAX_DELEGATION_CHAIN_DEPTH}.`
    )
  }
  if (links > maximumDepth) throw chainTooLong()
}

export function parseDelegationComponent(value: string): ComponentIdentifier {
  assertString(value, "component")
  const separator = value.indexOf(";")
  const name = separator < 0 ? value : value.slice(0, separator)
  const parameters = separator < 0 ? "" : value.slice(separator)
  let item: ReturnType<typeof parseSfInnerList>["items"][number] | undefined
  try {
    const escaped = name.replace(/\\/g, "\\\\").replace(/"/g, '\\"')
    item = parseSfInnerList(`("${escaped}"${parameters})`).items[0]
  } catch {
    throw parseError("Delegation component is malformed.")
  }
  if (item === undefined || typeof item.value !== "string") {
    throw parseError("Delegation component is malformed.")
  }
  const component = normalizeComponentIdentifier({
    name: item.value,
    ...(Object.keys(item.params ?? {}).length === 0
      ? {}
      : {
          params: item.params as NonNullable<ComponentIdentifier["params"]>
        })
  })
  if (
    component.name === "@signature-params" ||
    component.name === DELEGATION_FIELD_NAME ||
    serializeDelegationComponent(component) !== value
  ) {
    throw parseError("Delegation component is forbidden or non-canonical.")
  }
  return component
}

export function serializeDelegationComponent(
  component: ComponentIdentifier
): string {
  const serialized = serializeComponentIdentifier(component)
  if (!serialized.startsWith('"')) throw invalid("Component is invalid.")
  const end = findClosingQuote(serialized)
  if (end < 1) throw invalid("Component is invalid.")
  return `${JSON.parse(serialized.slice(0, end + 1))}${serialized.slice(end + 1)}`
}

/**
 * The canonical origin `input` already is: HTTPS, or HTTP loopback only when
 * `policy` allows it. Non-canonical values are rejected, never repaired.
 */
export function normalizeAudienceOrigin(
  input: string,
  policy: DelegationAudiencePolicy = {}
): string {
  const audience = parseCanonicalAudienceOrigin(input)
  if (audience.httpLoopback && policy.allowLoopbackAudiences !== true) {
    throw invalid(
      "HTTP loopback Audience requires explicit local-development policy."
    )
  }
  return audience.origin
}

export function isLoopbackAudienceOrigin(input: string): boolean {
  try {
    const audience = parseCanonicalAudienceOrigin(input)
    return isLoopback(new URL(audience.origin).hostname)
  } catch {
    return false
  }
}

function parseCanonicalAudienceOrigin(input: string): {
  httpLoopback: boolean
  origin: string
} {
  if (
    input.includes("*") ||
    /:\/\/[^/]*@/.test(input) ||
    /:\/\/[^/?#]*\.(?::\d+)?(?:[/?#]|$)/.test(input)
  ) {
    throw invalid("Audience must be an exact origin without a trailing dot.")
  }
  let url: URL
  try {
    url = new URL(input)
  } catch {
    throw invalid("Audience must be an absolute origin.")
  }
  if (
    url.origin === "null" ||
    url.username ||
    url.password ||
    (url.pathname !== "" && url.pathname !== "/") ||
    url.search ||
    url.hash ||
    url.hostname.endsWith(".")
  ) {
    throw invalid("Audience must contain only an RFC 6454 origin.")
  }
  const httpLoopback = url.protocol === "http:" && isLoopback(url.hostname)
  if (url.protocol !== "https:" && !httpLoopback) {
    throw invalid("Audience must use HTTPS except for loopback development.")
  }
  const normalized = url.origin.toLowerCase()
  if (normalized !== input) throw invalid("Audience must be canonical.")
  return { httpLoopback, origin: normalized }
}

export function validateDelegationAudiences(
  grant: Delegation,
  policy: DelegationAudiencePolicy = {}
): void {
  for (const { audience } of grant.audiencePermissions) {
    normalizeAudienceOrigin(audience, policy)
  }
}

export function validateDelegationStructure(grant: Delegation): void {
  if (
    typeof grant !== "object" ||
    grant === null ||
    Object.keys(grant).sort().join(",") !==
      "audiencePermissions,delegate,delegateProfile,epoch,id,issuer,maxRequestValiditySeconds,parentGrantHash,remainingDelegations,requireNonReplayable,requiredComponents,validAfter,validUntil"
  ) {
    throw parseError("Delegation has an invalid field set.")
  }
  if (!isJwkThumbprintId(grant.issuer))
    requireCanonicalIdentity(grant.issuer, "issuer")
  assertString(grant.delegateProfile, "delegateProfile")
  assertString(
    grant.delegate,
    "delegate",
    isEthereumDelegateProfile(grant.delegateProfile)
      ? MAX_DELEGATION_STRING_BYTES
      : MAX_DELEGATION_JWK_BYTES
  )
  validateDelegateProfile(grant)
  assertAudiencePermissions(grant.audiencePermissions)
  assertBytes32(grant.id, "id")
  assertInteger(grant.epoch, "epoch", 0, Number.MAX_SAFE_INTEGER)
  assertInteger(grant.validAfter, "validAfter", 0, Number.MAX_SAFE_INTEGER)
  assertInteger(grant.validUntil, "validUntil", 1, Number.MAX_SAFE_INTEGER)
  if (grant.validUntil <= grant.validAfter)
    throw parseError("Grant window is invalid.")
  assertInteger(
    grant.maxRequestValiditySeconds,
    "maxRequestValiditySeconds",
    1,
    0xffff_ffff
  )
  assertInteger(
    grant.remainingDelegations,
    "remainingDelegations",
    0,
    0xffff_ffff
  )
  if (typeof grant.requireNonReplayable !== "boolean") {
    throw parseError("requireNonReplayable must be Boolean.")
  }
  assertArray(grant.requiredComponents, "requiredComponents", false)
  for (const component of grant.requiredComponents)
    parseDelegationComponent(component)
  assertBytes32(grant.parentGrantHash, "parentGrantHash")
}

/**
 * Non-empty entries with distinct canonical audiences, each holding RFC 9651
 * Tokens. Canonical order is RECOMMENDED for signers but, like every other
 * grant array, not required: verifiers preserve the signed order.
 */
function assertAudiencePermissions(
  entries: Delegation["audiencePermissions"]
): void {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw parseError("audiencePermissions has an invalid entry count.")
  }
  if (entries.length > MAX_DELEGATION_ARRAY_ENTRIES) {
    throw tooLarge("audiencePermissions has too many entries.")
  }
  const audiences = new Set<string>()
  let tokens = 0
  for (const entry of entries) {
    if (
      typeof entry !== "object" ||
      entry === null ||
      Object.keys(entry).sort().join(",") !== "audience,permissions"
    ) {
      throw parseError(
        "audiencePermissions entries must contain an audience and its permissions."
      )
    }
    assertString(entry.audience, "audience")
    parseCanonicalAudienceOrigin(entry.audience)
    if (audiences.has(entry.audience)) {
      throw parseError("audiencePermissions must name each audience once.")
    }
    audiences.add(entry.audience)
    assertArray(
      entry.permissions,
      "permissions",
      false,
      MAX_DELEGATION_PERMISSION_TOKENS
    )
    tokens += entry.permissions.length
    if (tokens > MAX_DELEGATION_PERMISSION_TOKENS) {
      throw tooLarge("audiencePermissions has too many tokens.")
    }
    if (
      entry.permissions.some((permission) => !sfTokenPattern.test(permission))
    ) {
      throw parseError("permissions must contain RFC 9651 Tokens.")
    }
  }
}

function requireCanonicalIdentity(value: string, name: string) {
  assertString(value, name)
  const identity = parseKeyId(value)
  if (
    identity === null ||
    formatKeyId(identity.chainId, identity.address) !== value
  ) {
    throw parseError(`${name} must be a canonical CAIP-10 Account ID.`)
  }
  return identity
}

function assertArray(
  values: string[],
  name: string,
  nonEmpty: boolean,
  maximum = MAX_DELEGATION_ARRAY_ENTRIES
): void {
  if (!Array.isArray(values) || (nonEmpty && values.length === 0)) {
    throw parseError(`${name} has an invalid entry count.`)
  }
  if (values.length > maximum) {
    throw tooLarge(`${name} has too many entries.`)
  }
  for (const value of values) assertString(value, name)
}

function assertString(
  value: string,
  name: string,
  maximum = MAX_DELEGATION_STRING_BYTES
): void {
  if (typeof value !== "string") throw parseError(`${name} must be a String.`)
  if (!value.isWellFormed()) {
    throw parseError(`${name} must contain well-formed Unicode.`)
  }
  if (encoder.encode(value).length > maximum) {
    throw tooLarge(`${name} String is too large.`)
  }
}

function assertBytes32(value: string, name: string): void {
  if (!/^0x[0-9a-f]{64}$/.test(value)) {
    throw parseError(`${name} must be canonical bytes32.`)
  }
}

function assertInteger(
  value: number,
  name: string,
  minimum: number,
  maximum: number
): void {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw parseError(`${name} is outside its supported integer range.`)
  }
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false
  }
  return true
}

function isLoopback(hostname: string): boolean {
  const normalized = hostname.toLowerCase()
  if (
    normalized === "localhost" ||
    normalized === "[::1]" ||
    normalized === "::1"
  ) {
    return true
  }
  const match = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(normalized)
  return match?.slice(1).every((part) => Number(part) <= 255) ?? false
}

function findClosingQuote(value: string): number {
  let escaped = false
  for (let index = 1; index < value.length; index += 1) {
    const character = value[index]
    if (escaped) escaped = false
    else if (character === "\\") escaped = true
    else if (character === '"') return index
  }
  return -1
}

function invalid(message: string): Erc8128Error {
  return new Erc8128Error("INVALID_OPTIONS", message)
}

function parseError(message: string): Erc8128Error {
  return new Erc8128Error("PARSE_ERROR", message)
}

function tooLarge(message: string): Erc8128Error {
  return new Erc8128Error("DELEGATION_TOO_LARGE", message)
}

function chainTooLong(): Erc8128Error {
  return new Erc8128Error(
    "DELEGATION_CHAIN_TOO_LONG",
    "Delegation Chain exceeds the configured depth."
  )
}

import { sha256 } from "@noble/hashes/sha2.js"
import type { Delegation } from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { formatKeyId, parseKeyId } from "../keyId"
import { MAX_DELEGATION_JWK_BYTES } from "./limits"
import {
  importMlDsaKey,
  isMlDsaDelegateProfile,
  parseMlDsaJwk,
  verifyMlDsaSignature
} from "./mlDsa"

export const SUPPORTED_REGISTERED_DELEGATE_PROFILES = [
  "ecdsa-p256-sha256",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87"
] as const

const encoder = new TextEncoder()
const THUMBPRINT_PREFIX = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:"
const TOKEN = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*$/
/** Imported verification keys, least recently used first. */
const MAX_IMPORTED_DELEGATE_KEYS = 256
const importedDelegateKeys = new Map<string, CryptoKey | Uint8Array>()

/** An Ethereum Account delegate, verified as ERC-8128 verifies an Account. */
export function isEthereumDelegateProfile(profile: string): boolean {
  return profile === "erc8128"
}

/** Validate profile-bound material before any account classification or proof. */
export function validateDelegateProfile(
  grant: Pick<Delegation, "delegate" | "delegateProfile">
): void {
  const { delegate, delegateProfile } = grant
  if (typeof delegateProfile !== "string" || !TOKEN.test(delegateProfile)) {
    throw malformed("Delegate profile must be an RFC 9651 Token.")
  }
  if (typeof delegate !== "string")
    throw malformed("Delegate must be a string.")
  if (isEthereumDelegateProfile(delegateProfile)) {
    const account = parseKeyId(delegate)
    if (
      account === null ||
      formatKeyId(account.chainId, account.address) !== delegate
    ) {
      throw malformed("Ethereum delegate must be a canonical Account ID.")
    }
    return
  }
  if (delegateProfile.startsWith("hmac-")) {
    throw malformed("Symmetric delegation algorithms are forbidden.")
  }
  if (isMlDsaDelegateProfile(delegateProfile)) {
    assertJwkSize(delegate)
    parseMlDsaJwk(delegate, delegateProfile)
    return
  }
  if (delegateProfile !== "ecdsa-p256-sha256") {
    throw new Erc8128Error(
      "UNSUPPORTED_DELEGATE_PROFILE",
      "Delegate profile is unsupported."
    )
  }
  parseP256Jwk(delegate)
}

export function getDelegateId(
  grant: Pick<Delegation, "delegate" | "delegateProfile">
): string {
  validateDelegateProfile(grant)
  return computeDelegateId(grant)
}

/** The Delegate ID of a grant whose profile and key were already validated. */
export function computeDelegateId(
  grant: Pick<Delegation, "delegate" | "delegateProfile">
): string {
  return isEthereumDelegateProfile(grant.delegateProfile)
    ? grant.delegate
    : `${THUMBPRINT_PREFIX}${encodeBase64Url(sha256(encoder.encode(grant.delegate)))}`
}

/**
 * A registered delegate's signature of `message`: RFC 9421 P-256 with
 * fixed-width r || s and SHA-256 over the message, or ML-DSA over the message
 * itself.
 */
export async function verifyRegisteredDelegateSignature(
  profile: string,
  delegate: string,
  signature: Uint8Array,
  message: Uint8Array
): Promise<boolean | "unavailable"> {
  // A cached key was imported from this exact canonical JWK, which validated
  // under this profile.
  const cacheKey = `${profile} ${delegate}`
  const cached = takeImportedKey(cacheKey)
  if (cached === undefined) {
    validateDelegateProfile({ delegateProfile: profile, delegate })
    if (profile !== "ecdsa-p256-sha256" && !isMlDsaDelegateProfile(profile)) {
      throw new Erc8128Error(
        "UNSUPPORTED_DELEGATE_PROFILE",
        "Expected a registered delegate algorithm."
      )
    }
  }
  try {
    if (isMlDsaDelegateProfile(profile)) {
      const key =
        cached ??
        remember(
          cacheKey,
          await importMlDsaKey(profile, parseMlDsaJwk(delegate, profile))
        )
      return await verifyMlDsaSignature(profile, key, signature, message)
    }
    if (signature.length !== 64) return false
    const key = cached ?? remember(cacheKey, await importP256Key(delegate))
    if (!(key instanceof CryptoKey)) return "unavailable"
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      Uint8Array.from(signature),
      Uint8Array.from(message)
    )
  } catch {
    return "unavailable"
  }
}

function importP256Key(delegate: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    parseP256Jwk(delegate),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  )
}

/**
 * Keys are cached by profile and canonical public JWK, the exact thumbprint
 * input, so one entry per Delegate ID. Only successfully imported keys are
 * kept.
 */
function remember<Key extends CryptoKey | Uint8Array>(
  cacheKey: string,
  key: Key
): Key {
  importedDelegateKeys.set(cacheKey, key)
  if (importedDelegateKeys.size > MAX_IMPORTED_DELEGATE_KEYS) {
    const oldest = importedDelegateKeys.keys().next().value
    if (oldest !== undefined) importedDelegateKeys.delete(oldest)
  }
  return key
}

function takeImportedKey(cacheKey: string): CryptoKey | Uint8Array | undefined {
  const key = importedDelegateKeys.get(cacheKey)
  if (key !== undefined) {
    importedDelegateKeys.delete(cacheKey)
    importedDelegateKeys.set(cacheKey, key)
  }
  return key
}

function parseP256Jwk(delegate: string): {
  crv: "P-256"
  kty: "EC"
  x: string
  y: string
} {
  assertJwkSize(delegate)
  // Matching the exact thumbprint serialization also rejects duplicate, private,
  // additional, reordered, and escaped members without trusting JSON.parse.
  const match =
    /^\{"crv":"P-256","kty":"EC","x":"([A-Za-z0-9_-]+)","y":"([A-Za-z0-9_-]+)"\}$/.exec(
      delegate
    )
  if (match?.[1] === undefined || match[2] === undefined) {
    throw malformed("Delegate must be the canonical public P-256 JWK.")
  }
  const x = decodeCoordinate(match[1])
  const y = decodeCoordinate(match[2])
  // Reject out-of-range coordinates and points off the P-256 curve before RPC.
  const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn
  const b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn
  const xValue = bytesToInteger(x)
  const yValue = bytesToInteger(y)
  if (
    xValue >= p ||
    yValue >= p ||
    (yValue * yValue - xValue * xValue * xValue + 3n * xValue - b) % p !== 0n
  ) {
    throw malformed("Delegate JWK contains an invalid P-256 point.")
  }
  return { crv: "P-256", kty: "EC", x: match[1], y: match[2] }
}

function assertJwkSize(delegate: string): void {
  if (encoder.encode(delegate).length > MAX_DELEGATION_JWK_BYTES) {
    throw new Erc8128Error("DELEGATION_TOO_LARGE", "Delegate JWK is too large.")
  }
}

function bytesToInteger(bytes: Uint8Array): bigint {
  let value = 0n
  for (const byte of bytes) value = (value << 8n) | BigInt(byte)
  return value
}

function decodeCoordinate(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]{43}$/.test(value))
    throw malformed("JWK coordinate is invalid.")
  const bytes = Uint8Array.from(
    atob(`${value.replace(/-/g, "+").replace(/_/g, "/")}=`),
    (character) => character.charCodeAt(0)
  )
  if (encodeBase64Url(bytes) !== value)
    throw malformed("JWK coordinate is non-canonical.")
  return bytes
}

function encodeBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")
}

function malformed(message: string): Erc8128Error {
  return new Erc8128Error("PARSE_ERROR", message)
}

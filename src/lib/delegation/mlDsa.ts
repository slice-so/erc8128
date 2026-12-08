import type {
  MlDsaDelegateProfile,
  MlDsaSigningKey,
  RegisteredDelegateSigner
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { base64Decode, base64UrlEncode } from "../utilities"

/**
 * ML-DSA delegates (RFC 9964): JWS algorithms under RFC 9421 Section 3.3.7,
 * so a request omits `alg`. Pure ML-DSA with an empty context signs the
 * signature base, or a child grant's 66-byte EIP-712 signing input, as is.
 * WebCrypto signs and verifies where the runtime implements ML-DSA (Workers
 * with `webcrypto_modern_algorithms`, Node, Bun); elsewhere, browsers among
 * them, `@noble/post-quantum`, loaded only then.
 */

/** Public key and signature bytes of each parameter set (FIPS 204, Table 2). */
const SIZES: Record<
  MlDsaDelegateProfile,
  { publicKey: number; signature: number }
> = {
  "ML-DSA-44": { publicKey: 1_312, signature: 2_420 },
  "ML-DSA-65": { publicKey: 1_952, signature: 3_309 },
  "ML-DSA-87": { publicKey: 2_592, signature: 4_627 }
}

/**
 * WebCrypto's ML-DSA key formats (the WICG's modern algorithms), which
 * TypeScript's DOM types don't name yet.
 */
type MlDsaSubtle = {
  importKey(
    format: "raw-public" | "raw-seed",
    keyData: Uint8Array<ArrayBuffer>,
    algorithm: { name: MlDsaDelegateProfile },
    extractable: boolean,
    keyUsages: ("sign" | "verify")[]
  ): Promise<CryptoKey>
  exportKey(format: "jwk", key: CryptoKey): Promise<{ pub?: string }>
  generateKey(
    algorithm: { name: MlDsaDelegateProfile },
    extractable: boolean,
    keyUsages: ("sign" | "verify")[]
  ): Promise<CryptoKeyPair>
}

const mlDsaSubtle = (): MlDsaSubtle =>
  crypto.subtle as SubtleCrypto & MlDsaSubtle

/** RFC 9964 Section 6's thumbprint members, in order: the canonical public JWK. */
const PUBLIC_JWK =
  /^\{"alg":"(ML-DSA-(?:44|65|87))","kty":"AKP","pub":"([A-Za-z0-9_-]+)"\}$/

export function isMlDsaDelegateProfile(
  profile: string
): profile is MlDsaDelegateProfile {
  return Object.hasOwn(SIZES, profile)
}

/**
 * The raw public key of `delegate`, which must be `profile`'s canonical public
 * JWK. Matching the exact thumbprint serialization rejects duplicate,
 * private, additional, reordered and escaped members without JSON.parse.
 */
export function parseMlDsaJwk(
  delegate: string,
  profile: MlDsaDelegateProfile
): Uint8Array {
  const match = PUBLIC_JWK.exec(delegate)
  if (match?.[1] === undefined || match[2] === undefined) {
    throw malformed("Delegate must be the canonical public ML-DSA JWK.")
  }
  if (match[1] !== profile) {
    throw malformed("Delegate JWK's algorithm must be its delegate profile.")
  }
  const publicKey = base64Decode(match[2].replace(/-/g, "+").replace(/_/g, "/"))
  if (
    publicKey === null ||
    publicKey.length !== SIZES[profile].publicKey ||
    base64UrlEncode(publicKey) !== match[2]
  ) {
    throw malformed("Delegate JWK's public key is invalid.")
  }
  return publicKey
}

export function formatMlDsaJwk(
  profile: MlDsaDelegateProfile,
  publicKey: Uint8Array
): string {
  return `{"alg":"${profile}","kty":"AKP","pub":"${base64UrlEncode(publicKey)}"}`
}

/**
 * A key for `verifyMlDsaSignature`, imported once per delegate: WebCrypto's
 * where the runtime has ML-DSA, else the raw public key.
 */
export async function importMlDsaKey(
  profile: MlDsaDelegateProfile,
  publicKey: Uint8Array
): Promise<CryptoKey | Uint8Array> {
  if (!(await hasNativeMlDsa(profile))) return publicKey
  return mlDsaSubtle().importKey(
    "raw-public",
    Uint8Array.from(publicKey),
    { name: profile },
    false,
    ["verify"]
  )
}

export async function verifyMlDsaSignature(
  profile: MlDsaDelegateProfile,
  key: CryptoKey | Uint8Array,
  signature: Uint8Array,
  message: Uint8Array
): Promise<boolean> {
  if (signature.length !== SIZES[profile].signature) return false
  if (key instanceof Uint8Array) {
    return (await nobleMlDsa(profile)).verify(signature, message, key)
  }
  return crypto.subtle.verify(
    { name: profile },
    key,
    Uint8Array.from(signature),
    Uint8Array.from(message)
  )
}

/**
 * A fresh ML-DSA signing key to keep: generated inside WebCrypto, which never
 * lets it out, where the runtime implements ML-DSA; else a random 32-byte
 * seed (RFC 9964's private key). With its canonical public JWK.
 */
export async function generateMlDsaSigningKey({
  delegateProfile = "ML-DSA-44"
}: {
  delegateProfile?: MlDsaDelegateProfile
} = {}): Promise<MlDsaSigningKey> {
  if (!isMlDsaDelegateProfile(delegateProfile)) {
    throw new Erc8128Error(
      "UNSUPPORTED_DELEGATE_PROFILE",
      "Expected an ML-DSA delegate profile."
    )
  }
  if (!(await hasNativeMlDsa(delegateProfile))) {
    const seed = crypto.getRandomValues(new Uint8Array(32))
    const { publicKey } = (await nobleMlDsa(delegateProfile)).keygen(seed)
    return {
      delegateProfile,
      delegate: formatMlDsaJwk(delegateProfile, publicKey),
      key: seed
    }
  }
  const subtle = mlDsaSubtle()
  const { privateKey, publicKey } = await subtle.generateKey(
    { name: delegateProfile },
    false,
    ["sign", "verify"]
  )
  const exported = await subtle.exportKey("jwk", publicKey)
  if (typeof exported.pub !== "string") {
    throw new Erc8128Error(
      "UNSUPPORTED_REQUEST",
      "The runtime gave no ML-DSA public key."
    )
  }
  const delegate = `{"alg":"${delegateProfile}","kty":"AKP","pub":"${exported.pub}"}`
  parseMlDsaJwk(delegate, delegateProfile)
  return { delegateProfile, delegate, key: privateKey }
}

/**
 * A delegate signer for the 32-byte ML-DSA `seed`, or for a key
 * `generateMlDsaSigningKey` made: its canonical public JWK, and signatures of
 * whatever bytes it is given.
 */
export async function createMlDsaDelegateSigner(
  input:
    | { seed: Uint8Array; delegateProfile?: MlDsaDelegateProfile }
    | MlDsaSigningKey
): Promise<
  RegisteredDelegateSigner & { delegateProfile: MlDsaDelegateProfile }
> {
  const { delegateProfile, delegate, key } =
    "seed" in input ? await signingKeyOfSeed(input) : input
  if (!isMlDsaDelegateProfile(delegateProfile)) {
    throw new Erc8128Error(
      "UNSUPPORTED_DELEGATE_PROFILE",
      "Expected an ML-DSA delegate profile."
    )
  }
  parseMlDsaJwk(delegate, delegateProfile)
  if (key instanceof Uint8Array) {
    if (key.length !== 32) {
      throw new Erc8128Error("INVALID_OPTIONS", "An ML-DSA seed is 32 bytes.")
    }
    const mlDsa = await nobleMlDsa(delegateProfile)
    const { secretKey } = mlDsa.keygen(Uint8Array.from(key))
    return {
      delegateProfile,
      delegate,
      sign: async (message) => mlDsa.sign(Uint8Array.from(message), secretKey)
    }
  }
  const algorithm = { name: delegateProfile }
  return {
    delegateProfile,
    delegate,
    sign: async (message) =>
      new Uint8Array(
        await crypto.subtle.sign(algorithm, key, Uint8Array.from(message))
      )
  }
}

/** The signing key of a 32-byte `seed`: WebCrypto's where it has ML-DSA. */
async function signingKeyOfSeed({
  seed,
  delegateProfile = "ML-DSA-44"
}: {
  seed: Uint8Array
  delegateProfile?: MlDsaDelegateProfile
}): Promise<MlDsaSigningKey> {
  if (!isMlDsaDelegateProfile(delegateProfile)) {
    throw new Erc8128Error(
      "UNSUPPORTED_DELEGATE_PROFILE",
      "Expected an ML-DSA delegate profile."
    )
  }
  // RFC 9964 Section 7.3: the seed's length is checked.
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new Erc8128Error("INVALID_OPTIONS", "An ML-DSA seed is 32 bytes.")
  }
  if (!(await hasNativeMlDsa(delegateProfile))) {
    const { publicKey } = (await nobleMlDsa(delegateProfile)).keygen(
      Uint8Array.from(seed)
    )
    return {
      delegateProfile,
      delegate: formatMlDsaJwk(delegateProfile, publicKey),
      key: Uint8Array.from(seed)
    }
  }
  // One import gives the public key, from its export, and signs: whoever
  // holds this key holds its seed already.
  const subtle = mlDsaSubtle()
  const key = await subtle.importKey(
    "raw-seed",
    Uint8Array.from(seed),
    { name: delegateProfile },
    true,
    ["sign"]
  )
  const exported = await subtle.exportKey("jwk", key)
  if (typeof exported.pub !== "string") {
    throw new Erc8128Error(
      "UNSUPPORTED_REQUEST",
      "The runtime gave no ML-DSA public key."
    )
  }
  const delegate = `{"alg":"${delegateProfile}","kty":"AKP","pub":"${exported.pub}"}`
  parseMlDsaJwk(delegate, delegateProfile)
  return { delegateProfile, delegate, key }
}

const nativeSupport = new Map<MlDsaDelegateProfile, Promise<boolean>>()

/** Whether WebCrypto implements `profile` here, asked once per profile. */
function hasNativeMlDsa(profile: MlDsaDelegateProfile): Promise<boolean> {
  let supported = nativeSupport.get(profile)
  if (supported === undefined) {
    supported = (async () => {
      try {
        await mlDsaSubtle().importKey(
          "raw-public",
          new Uint8Array(SIZES[profile].publicKey),
          { name: profile },
          false,
          ["verify"]
        )
        return true
      } catch {
        return false
      }
    })()
    nativeSupport.set(profile, supported)
  }
  return supported
}

async function nobleMlDsa(profile: MlDsaDelegateProfile) {
  const { ml_dsa44, ml_dsa65, ml_dsa87 } = await import(
    "@noble/post-quantum/ml-dsa.js"
  )
  return profile === "ML-DSA-44"
    ? ml_dsa44
    : profile === "ML-DSA-65"
      ? ml_dsa65
      : ml_dsa87
}

function malformed(message: string): Erc8128Error {
  return new Erc8128Error("PARSE_ERROR", message)
}

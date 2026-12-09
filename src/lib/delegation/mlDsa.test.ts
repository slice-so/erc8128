import { describe, expect, test } from "bun:test"
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js"
import type { MlDsaDelegateProfile } from "../../types"
import { base64UrlEncode } from "../utilities"
import {
  getDelegateId,
  validateDelegateProfile,
  verifyRegisteredDelegateSignature
} from "./delegateProfile"
import { MAX_DELEGATION_JWK_BYTES } from "./limits"
import {
  createMlDsaDelegateSigner,
  formatMlDsaJwk,
  generateMlDsaSigningKey,
  importMlDsaKey,
  parseMlDsaJwk,
  verifyMlDsaSignature
} from "./mlDsa"

const seed = Uint8Array.from({ length: 32 }, (_, index) => index + 1)
const message = new TextEncoder().encode("signature base")
const noble = {
  "ML-DSA-44": ml_dsa44,
  "ML-DSA-65": ml_dsa65,
  "ML-DSA-87": ml_dsa87
} as const
const sizes = {
  "ML-DSA-44": { publicKey: 1_312, signature: 2_420 },
  "ML-DSA-65": { publicKey: 1_952, signature: 3_309 },
  "ML-DSA-87": { publicKey: 2_592, signature: 4_627 }
} as const
const profiles = Object.keys(noble) as MlDsaDelegateProfile[]

describe("ML-DSA delegates", () => {
  test.each(profiles)(
    "%s: the signer's key is FIPS 204's for its seed, in RFC 9964's canonical JWK",
    async (profile) => {
      const signer = await createMlDsaDelegateSigner({
        seed,
        delegateProfile: profile
      })
      const { publicKey } = noble[profile].keygen(seed)
      expect(signer.delegateProfile).toBe(profile)
      expect(signer.delegate).toBe(
        `{"alg":"${profile}","kty":"AKP","pub":"${base64UrlEncode(publicKey)}"}`
      )
      expect(parseMlDsaJwk(signer.delegate, profile)).toEqual(publicKey)
      expect(publicKey.length).toBe(sizes[profile].publicKey)
      expect(
        new TextEncoder().encode(signer.delegate).length
      ).toBeLessThanOrEqual(MAX_DELEGATION_JWK_BYTES)
      expect(() =>
        validateDelegateProfile({
          delegateProfile: profile,
          delegate: signer.delegate
        })
      ).not.toThrow()
      // RFC 9278: the Delegate ID is the SHA-256 thumbprint of the JWK as is.
      expect(
        getDelegateId({ delegateProfile: profile, delegate: signer.delegate })
      ).toMatch(
        /^urn:ietf:params:oauth:jwk-thumbprint:sha-256:[A-Za-z0-9_-]{43}$/
      )
    }
  )

  test.each(profiles)(
    "%s: WebCrypto and the JavaScript fallback verify each other's signatures",
    async (profile) => {
      const signer = await createMlDsaDelegateSigner({
        seed,
        delegateProfile: profile
      })
      const publicKey = parseMlDsaJwk(signer.delegate, profile)
      const signature = await signer.sign(message)
      expect(signature.length).toBe(sizes[profile].signature)
      // A raw public key takes the fallback; an imported one WebCrypto.
      expect(
        await verifyMlDsaSignature(profile, publicKey, signature, message)
      ).toBe(true)
      expect(
        await verifyMlDsaSignature(
          profile,
          await importMlDsaKey(profile, publicKey),
          noble[profile].sign(message, noble[profile].keygen(seed).secretKey),
          message
        )
      ).toBe(true)
      expect(
        await verifyRegisteredDelegateSignature(
          profile,
          signer.delegate,
          signature,
          message
        )
      ).toBe(true)
    }
  )

  test("refuses a signature of another message, length or key", async () => {
    const signer = await createMlDsaDelegateSigner({ seed })
    const other = await createMlDsaDelegateSigner({
      seed: seed.map((b) => b ^ 1)
    })
    const signature = await signer.sign(message)
    const verify = (delegate: string, bytes: Uint8Array, signed = message) =>
      verifyRegisteredDelegateSignature("ML-DSA-44", delegate, bytes, signed)
    expect(await verify(signer.delegate, signature, message.slice(1))).toBe(
      false
    )
    expect(await verify(other.delegate, signature)).toBe(false)
    expect(await verify(signer.delegate, signature.slice(0, -1))).toBe(false)
    expect(
      await verify(signer.delegate, Uint8Array.from([...signature, 0]))
    ).toBe(false)
    const flipped = Uint8Array.from(signature)
    flipped[100] = (flipped[100] ?? 0) ^ 1
    expect(await verify(signer.delegate, flipped)).toBe(false)
  })

  test("takes only the canonical public JWK of its own profile", async () => {
    const signer = await createMlDsaDelegateSigner({ seed })
    const publicKey = parseMlDsaJwk(signer.delegate, "ML-DSA-44")
    const pub = base64UrlEncode(publicKey)
    const refused = [
      // Members reordered, added, private, or with whitespace.
      `{"kty":"AKP","alg":"ML-DSA-44","pub":"${pub}"}`,
      `{"alg":"ML-DSA-44","kty":"AKP","pub":"${pub}","use":"sig"}`,
      `{"alg":"ML-DSA-44","kty":"AKP","priv":"${base64UrlEncode(seed)}","pub":"${pub}"}`,
      `{ "alg":"ML-DSA-44","kty":"AKP","pub":"${pub}"}`,
      // Another key type, padding, standard base64, a key a byte short.
      `{"alg":"ML-DSA-44","kty":"OKP","pub":"${pub}"}`,
      `{"alg":"ML-DSA-44","kty":"AKP","pub":"${pub}="}`,
      `{"alg":"ML-DSA-44","kty":"AKP","pub":"${pub.replace(/-/g, "+").replace(/_/g, "/")}"}`,
      formatMlDsaJwk("ML-DSA-44", publicKey.slice(1))
    ]
    for (const delegate of refused) {
      expect(() =>
        validateDelegateProfile({ delegateProfile: "ML-DSA-44", delegate })
      ).toThrow()
    }
    // A key of one parameter set named by another profile.
    expect(() =>
      validateDelegateProfile({
        delegateProfile: "ML-DSA-65",
        delegate: signer.delegate
      })
    ).toThrow("Delegate JWK's algorithm must be its delegate profile.")
    expect(() =>
      validateDelegateProfile({
        delegateProfile: "ML-DSA-44",
        delegate: `{"alg":"ML-DSA-44","kty":"AKP","pub":"${"A".repeat(4_096)}"}`
      })
    ).toThrow("Delegate JWK is too large.")
  })

  test("refuses a seed that isn't 32 bytes", async () => {
    await expect(
      createMlDsaDelegateSigner({ seed: seed.slice(1) })
    ).rejects.toThrow("An ML-DSA seed is 32 bytes.")
  })

  test("refuses a profile that isn't ML-DSA, for a seed or a kept key", async () => {
    // What a JavaScript caller may pass, outside the type.
    const delegateProfile = "ecdsa-p256-sha256" as MlDsaDelegateProfile
    const kept = await generateMlDsaSigningKey()
    for (const make of [
      () => generateMlDsaSigningKey({ delegateProfile }),
      () => createMlDsaDelegateSigner({ seed, delegateProfile }),
      () => createMlDsaDelegateSigner({ ...kept, delegateProfile })
    ]) {
      await expect(make()).rejects.toThrow(
        "Expected an ML-DSA delegate profile."
      )
    }
  })

  test.each(profiles)(
    "%s: a generated key signs for its JWK, kept in WebCrypto or as a seed",
    async (profile) => {
      const kept = await generateMlDsaSigningKey({ delegateProfile: profile })
      // Bun implements ML-DSA, so the key is one WebCrypto won't export.
      expect(kept.key).toBeInstanceOf(CryptoKey)
      expect((kept.key as CryptoKey).extractable).toBe(false)
      const publicKey = parseMlDsaJwk(kept.delegate, profile)
      const signer = await createMlDsaDelegateSigner(kept)
      expect(signer.delegate).toBe(kept.delegate)
      expect(
        noble[profile].verify(await signer.sign(message), message, publicKey)
      ).toBe(true)
      // A seed kept where WebCrypto has no ML-DSA signs as its own key.
      const fromSeed = await createMlDsaDelegateSigner({
        delegateProfile: profile,
        delegate: formatMlDsaJwk(
          profile,
          noble[profile].keygen(seed).publicKey
        ),
        key: Uint8Array.from(seed)
      })
      expect(fromSeed.delegate).toBe(
        (await createMlDsaDelegateSigner({ seed, delegateProfile: profile }))
          .delegate
      )
      expect(
        noble[profile].verify(
          await fromSeed.sign(message),
          message,
          noble[profile].keygen(seed).publicKey
        )
      ).toBe(true)
      await expect(
        createMlDsaDelegateSigner({ ...kept, key: new Uint8Array(31) })
      ).rejects.toThrow("An ML-DSA seed is 32 bytes.")
    }
  )
})

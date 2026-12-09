import { describe, expect, test } from "bun:test"
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js"
import fixture from "../../../test/fixtures/ml-dsa-44-vectors.json"
import { loadMlDsaWithoutWebCrypto } from "../../../test/mlDsaWithoutWebCrypto"
import { base64Decode } from "../utilities"
import {
  getDelegateId,
  verifyRegisteredDelegateSignature
} from "./delegateProfile"
import {
  createMlDsaDelegateSigner,
  formatMlDsaJwk,
  importMlDsaKey,
  parseMlDsaJwk,
  verifyMlDsaSignature
} from "./mlDsa"

// Known answers from NIST's ACVP and RFC 9964 (sources in the fixture), each
// checked through WebCrypto, which Bun implements, and through the
// JavaScript implementation a browser without it uses.
const javascript = await loadMlDsaWithoutWebCrypto()

const bytes = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))
const base64Url = (value: string) => {
  const decoded = base64Decode(value.replace(/-/g, "+").replace(/_/g, "/"))
  if (decoded === null) throw new Error("Invalid base64url.")
  return decoded
}

describe("ML-DSA-44 known answers", () => {
  test.each(fixture.keyGen.vectors.map((vector) => [vector.tcId, vector]))(
    "ACVP keyGen tcId %d: a seed's delegate is FIPS 204's public key",
    async (_, vector) => {
      const seed = bytes(vector.seed)
      const delegate = formatMlDsaJwk("ML-DSA-44", bytes(vector.pk))
      for (const runtime of [{ createMlDsaDelegateSigner }, javascript]) {
        const signer = await runtime.createMlDsaDelegateSigner({ seed })
        expect(signer.delegate).toBe(delegate)
      }
      expect(parseMlDsaJwk(delegate, "ML-DSA-44")).toEqual(bytes(vector.pk))
    }
  )

  test.each(fixture.verify.vectors.map((vector) => [vector.tcId, vector]))(
    "ACVP signature tcId %d verifies as its source says, under the empty context only",
    async (_, vector) => {
      const publicKey = bytes(vector.pk)
      const signature = bytes(vector.signature)
      const message = bytes(vector.message)
      // A generated signature is valid; a verification case says so itself.
      const valid = vector.file === "sigGen" || vector.testPassed === true
      // RFC 9964 Section 2: JOSE's ML-DSA signs under the empty context.
      const expected = valid && vector.context === ""
      expect(
        ml_dsa44.verify(signature, message, publicKey, {
          context: bytes(vector.context)
        })
      ).toBe(valid)
      expect(
        await verifyMlDsaSignature("ML-DSA-44", publicKey, signature, message)
      ).toBe(expected)
      expect(
        await verifyMlDsaSignature(
          "ML-DSA-44",
          await importMlDsaKey("ML-DSA-44", publicKey),
          signature,
          message
        )
      ).toBe(expected)
      expect(
        await verifyRegisteredDelegateSignature(
          "ML-DSA-44",
          formatMlDsaJwk("ML-DSA-44", publicKey),
          signature,
          message
        )
      ).toBe(expected)
    }
  )

  test("RFC 9964's JOSE example: its key, thumbprint and JWS", async () => {
    const example = fixture.rfc9964
    const delegate = `{"alg":"ML-DSA-44","kty":"AKP","pub":"${example.pub}"}`
    for (const runtime of [{ createMlDsaDelegateSigner }, javascript]) {
      const signer = await runtime.createMlDsaDelegateSigner({
        seed: bytes(example.seed)
      })
      expect(signer.delegate).toBe(delegate)
    }
    // The `kid` is the key's RFC 9964 thumbprint, the Delegate ID's digest.
    expect(getDelegateId({ delegateProfile: "ML-DSA-44", delegate })).toBe(
      `urn:ietf:params:oauth:jwk-thumbprint:sha-256:${example.kid}`
    )
    const [header = "", payload = "", signature = ""] = example.jws.split(".")
    expect(JSON.parse(new TextDecoder().decode(base64Url(header)))).toEqual({
      alg: "ML-DSA-44",
      kid: example.kid
    })
    const signingInput = new TextEncoder().encode(`${header}.${payload}`)
    const publicKey = parseMlDsaJwk(delegate, "ML-DSA-44")
    for (const key of [
      publicKey,
      await importMlDsaKey("ML-DSA-44", publicKey)
    ]) {
      expect(
        await verifyMlDsaSignature(
          "ML-DSA-44",
          key,
          base64Url(signature),
          signingInput
        )
      ).toBe(true)
    }
  })
})

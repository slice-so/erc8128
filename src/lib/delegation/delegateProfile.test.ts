import { describe, expect, spyOn, test } from "bun:test"
import { sha256 } from "@noble/hashes/sha2.js"
import { hashTypedData, keccak256, recoverAddress } from "viem"
import { BoundedMemoryNonceStore } from "../../stores"
import type { DelegationStatusContext } from "../../types"
import { verifyRequest } from "../../verify"
import { createSignatureBaseMinimal } from "../engine/createSignatureBase"
import {
  parseSignatureHeader,
  parseSignatureInputHeader
} from "../engine/createSignatureInput"
import { base64Decode, bytesToHex, hexToBytes } from "../utilities"
import {
  getDelegateId,
  validateDelegateProfile,
  verifyRegisteredDelegateSignature
} from "./delegateProfile"
import { resolveDelegationChain } from "./delegationChain"
import {
  decodeDelegationLink,
  encodeDelegationLink,
  formatDelegationField,
  getDelegationProofMessage,
  getDelegationTypedData,
  hashDelegation,
  hashDelegationStruct,
  parseDelegationField
} from "./delegationField"
import {
  p0,
  p0Base64,
  p0Grant,
  q1,
  q1Base64,
  q1Grant,
  q2,
  q2Base64,
  q2Grant
} from "./profileFixtures"
import { resolveDelegationRevocations } from "./revocation"

const root = {
  chainId: 1,
  address: "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"
} as const
const p0Id =
  "urn:ietf:params:oauth:jwk-thumbprint:sha-256:uhdbksqePVMcTx2Fvr5RY78RjuSE2bd16nNAkdfZ36I"

describe("registered delegate profiles", () => {
  test("matches the P-256 grant digest, thumbprint, and compact CBOR vector", () => {
    expect(getDelegateId(p0Grant)).toBe(p0Id)
    expect(hashDelegation(p0Grant)).toBe(
      "0x9076f9d9e2fa7fb6129100dc1d14718da13940627aa8eca15c02c1dca3693a37"
    )
    const encoded = encodeDelegationLink(p0)
    expect(encoded).toHaveLength(364)
    expect(btoa(String.fromCharCode(...encoded))).toBe(
      "jHgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU2gWpAYXV0aG9yaXR5WEHBZAEzbl0B34OceJo2nl4ZWPhRo1J5X0/VntfvitY63klyg0Pe0SiyQwmF+iLoiKruDnCY9xGFPLyfY6kB+MShHA=="
    )
    expect(decodeDelegationLink(encoded)).toEqual(p0)
  })

  test("hashes a JWK-issued grant in its inherited Ethereum domain", () => {
    expect(() => hashDelegation(q2Grant)).toThrow("Revocation Account")
    expect(hashDelegation(q2Grant, root)).toBe(
      "0x1b2f4af9518d96861567ebd0cf309df2f75db25d17e68789d68cb96e859aa5ca"
    )
    const message = getDelegationProofMessage(q2Grant, root)
    expect(message).toHaveLength(66)
    expect(bytesToHex(message)).toBe(
      "0x190181f36502e0c2dc373965d1d7e53c4cd7a15510bd26a776749142c2e6a1b29ecf4a5407e38317052ca05370e5e700ef1d7fbba931830ba81f6e6a1858d77c7481"
    )
    expect(keccak256(message)).toBe(hashDelegation(q2Grant, root))
    expect(encodeDelegationLink(q2)).toHaveLength(343)
    expect(encodeDelegationLink(q2)[0]).toBe(0x8b)
  })

  test("verifies the fixed P-256 child proof over B, rejecting digest input", async () => {
    const message = hexToBytes(
      "0x190181f36502e0c2dc373965d1d7e53c4cd7a15510bd26a776749142c2e6a1b29ecf86ba1938980ad82fc24ba9ce7a85c5de39ccfe97cded6fa6b09968273f2c145e"
    )
    const signature = hexToBytes(
      "0xce02f19dac426b63cf4e1d8d7bc0f78e58e4117c211b2d882af3d4765fc310e0af7f5fe51d1f31afd1107f8b6c281461a5c3f92be60c3e5388a8a6c87ffa26aa"
    )
    expect(
      await verifyRegisteredDelegateSignature(
        p0Grant.delegateProfile,
        p0Grant.delegate,
        signature,
        message
      )
    ).toBe(true)
    expect(
      await verifyRegisteredDelegateSignature(
        p0Grant.delegateProfile,
        p0Grant.delegate,
        signature,
        hexToBytes(keccak256(message))
      )
    ).toBe(false)
    expect(
      await verifyRegisteredDelegateSignature(
        p0Grant.delegateProfile,
        p0Grant.delegate,
        new Uint8Array(65),
        message
      )
    ).toBe(false)
  })

  test("imports each registered delegate key once", async () => {
    const key = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )
    const { x, y } = await crypto.subtle.exportKey("jwk", key.publicKey)
    const delegate = JSON.stringify({ crv: "P-256", kty: "EC", x, y })
    const message = new TextEncoder().encode("cached key")
    const signature = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        key.privateKey,
        message
      )
    )
    const importKey = spyOn(crypto.subtle, "importKey")
    try {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        expect(
          await verifyRegisteredDelegateSignature(
            "ecdsa-p256-sha256",
            delegate,
            signature,
            message
          )
        ).toBe(true)
      }
      expect(
        await verifyRegisteredDelegateSignature(
          "ecdsa-p256-sha256",
          delegate,
          signature,
          new TextEncoder().encode("other message")
        )
      ).toBe(false)
      expect(importKey).toHaveBeenCalledTimes(1)
    } finally {
      importKey.mockRestore()
    }
  })

  test("rejects malformed, private, ambiguous, and off-curve JWK material", () => {
    for (const delegate of [
      ` ${p0Grant.delegate}`,
      p0Grant.delegate.replace(
        '"crv":"P-256",',
        '"crv":"P-256","crv":"P-256",'
      ),
      p0Grant.delegate.replace('"crv":"P-256",', '"kty":"EC","crv":"P-256",'),
      p0Grant.delegate.replace("}", ',"d":"secret"}'),
      p0Grant.delegate.replace("}", ',"alg":"ES256"}'),
      p0Grant.delegate.replace(
        "sBoXKnakYCyS0yQsuJfd4wJMdA3rshW0xrCq6Twikak",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      ),
      p0Grant.delegate.replace("Twikak", "Twikal")
    ]) {
      expect(() => validateDelegateProfile({ ...p0Grant, delegate })).toThrow()
    }
    expect(() =>
      validateDelegateProfile({ ...p0Grant, delegateProfile: "hmac-sha256" })
    ).toThrow("Symmetric")
    expect(() =>
      validateDelegateProfile({ ...p0Grant, delegateProfile: "ed25519" })
    ).toThrow("unsupported")
    expect(() =>
      validateDelegateProfile({ ...p0Grant, delegateProfile: "not a token" })
    ).toThrow("Token")
  })

  test("reconstructs JWK child issuer and epoch, and binds its revocation handle", () => {
    const child = {
      ...q2,
      grant: {
        ...q2Grant,
        issuer: p0Id,
        epoch: p0Grant.epoch,
        remainingDelegations: 1,
        parentGrantHash: hashDelegation(p0Grant)
      }
    }
    const encoded = encodeDelegationLink(child)
    expect(decodeDelegationLink(encoded, p0Grant)).toEqual(child)
    expect(
      decodeDelegationLink(encoded, { ...p0Grant, epoch: 9 }).grant.epoch
    ).toBe(9)
    const parsed = parseDelegationField(
      formatDelegationField({ links: [p0, child] })
    )
    expect(resolveDelegationChain(parsed).chain.links).toEqual([p0, child])
    const contexts = resolveDelegationRevocations(parsed.chain)
    expect(contexts).toEqual([
      { revocationAccount: root, registryHandle: p0Grant.id },
      {
        revocationAccount: root,
        registryHandle: keccak256(
          `0x${child.grant.parentGrantHash.slice(2)}${child.grant.id.slice(2)}`
        )
      }
    ])
    expect(() => hashDelegation(p0Grant, { ...root, chainId: 10 })).toThrow()
  })

  test("a zero child parent digest remains a continuity failure after decoding", () => {
    const child = {
      ...q2,
      grant: {
        ...q2Grant,
        issuer: p0Id,
        parentGrantHash: `0x${"00".repeat(32)}` as const
      }
    }
    const field = formatDelegationField({ links: [p0, child] })
    const parsed = parseDelegationField(field)
    expect(parsed.chain.links[1]?.grant.parentGrantHash).toBe(
      child.grant.parentGrantHash
    )
    expect(() => resolveDelegationChain(parsed)).toThrow("continuity")
  })

  test("an Audience without tokens removes its authority there and delegation depth must decrease", () => {
    const child = {
      ...q2,
      grant: {
        ...q2Grant,
        issuer: p0Id,
        audienceScopes: [{ audience: "https://api.example", scopes: [] }],
        parentGrantHash: hashDelegation(p0Grant)
      }
    }
    const parse = () =>
      parseDelegationField(formatDelegationField({ links: [p0, child] }))
    expect(resolveDelegationChain(parse()).effectiveAudienceScopes).toEqual([
      { audience: "https://api.example", scopes: [] }
    ])
    child.grant.remainingDelegations = p0Grant.remainingDelegations
    expect(() => resolveDelegationChain(parse())).toThrow("broadens")
  })

  // ERC-8395 test-vectors.md, "P-256 leaf vector" and "JWK redelegation vector".
  const vectorRequest = (
    field: string,
    signatureInput: string,
    signature: string
  ) =>
    new Request("https://api.example/resource?x=1", {
      headers: {
        "erc-8128-delegation": field,
        "signature-input": signatureInput,
        signature
      }
    })
  const signedParts = (request: Request) => {
    const input = request.headers.get("signature-input") ?? ""
    const candidate = parseSignatureInputHeader(input)[0]
    if (candidate === undefined) throw new Error("Missing vector candidate.")
    const signature = base64Decode(
      parseSignatureHeader(request.headers.get("signature") ?? "").get(
        candidate.label
      ) ?? ""
    )
    if (signature === null) throw new Error("Missing vector signature.")
    return {
      base: createSignatureBaseMinimal({
        request,
        components: candidate.components,
        signatureParamsValue: candidate.signatureParamsValue
      }),
      signature
    }
  }
  const verifyVector = (
    request: Request,
    onStatuses?: (contexts: readonly DelegationStatusContext[]) => void
  ) =>
    verifyRequest({
      request,
      nonceStore: new BoundedMemoryNonceStore(),
      policy: {
        now: () => 1_700_000_001,
        clockSkewSec: 30,
        authority: { scopes: ["resource:read"] },
        delegation: {
          verifyStatuses: (contexts) => {
            onStatuses?.(contexts)
            return contexts.map(() => "valid" as const)
          }
        }
      },
      verifyDigest: async ({ address, digest, signature }) =>
        (await recoverAddress({ hash: digest, signature })).toLowerCase() ===
        address.toLowerCase(),
      verifyMessage: () => false
    })

  test("executes the published P-256 leaf request vector", async () => {
    const request = vectorRequest(
      `g0=:${p0Base64}:`,
      `request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="VVVVVVVVVVVVVVVVVVVVVQ";keyid="${p0Id}";tag="erc8128-delegated"`,
      "request=:pPv30AltqdJ+kzOFaXi1khdFjyuwrb6ZsHwOAZgD+uMcyt5UFs7jA+xlvmsdWvm9JvROSqI8mXQJNZwAQHSEaw==:"
    )
    expect(btoa(String.fromCharCode(...encodeDelegationLink(p0)))).toBe(
      p0Base64
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(899)
    expect(bytesToHex(sha256(base))).toBe(
      "0xdd31a5d523cd004778b97006db09b229c783a2580dc4403f618073de91dbba9c"
    )
    expect(bytesToHex(signature)).toBe(
      "0xa4fbf7d0096da9d27e9333856978b59217458f2bb0adbe99b07c0e019803fae31ccade5416cee303ec65be6b1d5af9bd26f44e4aa23c997409359c004074846b"
    )
    let contexts: readonly DelegationStatusContext[] = []
    expect(
      await verifyVector(request, (checked) => {
        contexts = checked
      })
    ).toMatchObject({
      ok: true,
      delegated: true,
      principal: root,
      signer: { keyid: p0Id },
      delegationIds: [p0Grant.id]
    })
    expect(contexts.map(({ registryHandle }) => registryHandle)).toEqual([
      p0Grant.id
    ])
  })

  test("executes the published JWK redelegation vector values", async () => {
    expect(hashDelegationStruct(q1Grant)).toEqual(
      hexToBytes(
        "0x86ba1938980ad82fc24ba9ce7a85c5de39ccfe97cded6fa6b09968273f2c145e"
      )
    )
    expect(hashTypedData(getDelegationTypedData(q1Grant, root))).toBe(
      "0x0e9b33ebb4e37986b080424da47f55718839f411978283645b486d221e3f1779"
    )
    expect(
      btoa(String.fromCharCode(...encodeDelegationLink(q2, q1Grant)))
    ).toBe(q2Base64)
    // Revocation handles: Root's namespace, keccak256(parentGrantHash || id).
    expect(resolveDelegationRevocations({ links: [p0, q1, q2] })).toEqual([
      { revocationAccount: root, registryHandle: p0Grant.id },
      {
        revocationAccount: root,
        registryHandle:
          "0x040f13b368887c459cf2f985b1bc73446ec246a83c23037979987a87dcbf2ccc"
      },
      {
        revocationAccount: root,
        registryHandle:
          "0xb263dc754057d67f6634bcdefdebb8433b88e7942dc91d2d728184d458a0e62f"
      }
    ])

    const request = vectorRequest(
      `g0=:${p0Base64}:, g1=:${q1Base64}:, g2=:${q2Base64}:`,
      'request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="ZmZmZmZmZmZmZmZmZmZmZg";keyid="urn:ietf:params:oauth:jwk-thumbprint:sha-256:dua6RYkNcqxX7xRiMQ5XZyMedBizg7y9jkqbcMKgldM";tag="erc8128-delegated"',
      "request=:y8NPgflU9l+h6deZeRpy4ISq5DyKDfa4epHv5P+VMAmuvGu5WdkSAORqblGB5pxDRWPzC+ZNYADPWK71xPYn5w==:"
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(1_757)
    expect(bytesToHex(sha256(base))).toBe(
      "0x5294d565fba8859deab1b938600e8b6c598293a0a49f98ff50800a4157921da3"
    )
    expect(bytesToHex(signature)).toBe(
      "0xcbc34f81f954f65fa1e9d799791a72e084aae43c8a0df6b87a91efe4ff953009aebc6bb959d91200e46a6e5181e69c434563f30be64d6000cf58aef5c4f627e7"
    )
    expect(
      await verifyRegisteredDelegateSignature(
        q2Grant.delegateProfile,
        q2Grant.delegate,
        signature,
        base
      )
    ).toBe(true)
    // This verifier does not implement Ed25519, the profile `q1` names.
    expect(await verifyVector(request)).toEqual({
      ok: false,
      reason: "unsupported_delegate_profile"
    })
  })
})

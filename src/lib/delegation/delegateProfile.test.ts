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
      "0x3af591a698a22aef5cb2386b9fc0ab8c7c26268a69bda5ad0b2458d24b8d8237"
    )
    const encoded = encodeDelegationLink(p0)
    expect(encoded).toHaveLength(365)
    expect(btoa(String.fromCharCode(...encoded))).toBe(
      "jXgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVhBdOhb8guMdNJvlRS54N/fZMtB0nngYurI4ty5cohtl9xVvGy6NAYCYpnrekh7NNknmOTMp8ka7fjid63P+9vxghs="
    )
    expect(decodeDelegationLink(encoded)).toEqual(p0)
  })

  test("hashes a JWK-issued grant in its inherited Ethereum domain", () => {
    expect(() => hashDelegation(q2Grant)).toThrow("Revocation Account")
    expect(hashDelegation(q2Grant, root)).toBe(
      "0x0d600692f4b28c8d4b6de67014b902cb536696c2de710a6b53bfd2e749613807"
    )
    const message = getDelegationProofMessage(q2Grant, root)
    expect(message).toHaveLength(66)
    expect(bytesToHex(message)).toBe(
      "0x1901750e55fd02747bf6c01af7a1c954aef9438655a5365f7f0561a007e4e169edfd1231d82c4afc17a6d5c7b650115a3eabb2399bffa8c9d7c6ae5dc8fa4df4a72e"
    )
    expect(keccak256(message)).toBe(hashDelegation(q2Grant, root))
    expect(encodeDelegationLink(q2)).toHaveLength(344)
    expect(encodeDelegationLink(q2)[0]).toBe(0x8c)
  })

  test("verifies the fixed P-256 child proof over B, rejecting digest input", async () => {
    const message = hexToBytes(
      "0x1901750e55fd02747bf6c01af7a1c954aef9438655a5365f7f0561a007e4e169edfdf757f1b7d98b73495a5db92d646d30711a3017e5ef469b898eab523ce8123fc1"
    )
    const signature = hexToBytes(
      "0x44dcd5262f2cf9b40a5f9379983b6ff006d46723e34d4440a654aaed08fe4ba83343ea4db94e6bb66bb5681ec0553815a3437e756f19e58ce0dbc95cff6698d0"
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
        audiencePermissions: [
          { audience: "https://api.example", permissions: [] }
        ],
        parentGrantHash: hashDelegation(p0Grant)
      }
    }
    const parse = () =>
      parseDelegationField(formatDelegationField({ links: [p0, child] }))
    expect(
      resolveDelegationChain(parse()).effectiveAudiencePermissions
    ).toEqual([{ audience: "https://api.example", permissions: [] }])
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
        principal: "delegated",
        delegation: {
          requiredPermissions: ["resource:read"],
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
      "request=:DNcx8gJANHG3j5bgj66W5jQ/J/NYpqqmctkRpGPU6siOMPCF0lMysuJl+B5/cMimxzqbfDhmz/NT/fS4ptrDJg==:"
    )
    expect(btoa(String.fromCharCode(...encodeDelegationLink(p0)))).toBe(
      p0Base64
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(899)
    expect(bytesToHex(sha256(base))).toBe(
      "0x8cdc80635cd29a10a2afd93cf5ac048e9042ad6bd8d3b8a011126c24c66388d4"
    )
    expect(bytesToHex(signature)).toBe(
      "0x0cd731f202403471b78f96e08fae96e6343f27f358a6aaa672d911a463d4eac88e30f085d25332b2e265f81e7f70c8a6c73a9b7c3866cff353fdf4b8a6dac326"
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
        "0xf757f1b7d98b73495a5db92d646d30711a3017e5ef469b898eab523ce8123fc1"
      )
    )
    expect(hashTypedData(getDelegationTypedData(q1Grant, root))).toBe(
      "0x24fde4ec5076c40f52edda0b1539e667324f32028059228338dcfd7ec6de7056"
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
          "0xaa396f63df553558d9e2401ae6b9a6bed1a0e455e6bf74a50c1e3f4105f51f9a"
      },
      {
        revocationAccount: root,
        registryHandle:
          "0x1ee3d0ba7f8a47675a09470177672ff8678e59aadb0d2c5d69538aae269a5f9a"
      }
    ])

    const request = vectorRequest(
      `g0=:${p0Base64}:, g1=:${q1Base64}:, g2=:${q2Base64}:`,
      'request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="ZmZmZmZmZmZmZmZmZmZmZg";keyid="urn:ietf:params:oauth:jwk-thumbprint:sha-256:dua6RYkNcqxX7xRiMQ5XZyMedBizg7y9jkqbcMKgldM";tag="erc8128-delegated"',
      "request=:EG6/mgwykh7XpAQ3/+GxdJ6JKxn1y4NDmV2z7+ppgN0JujAwalJCZ4IWjkQAH90zP0DAfy5wMddEg0SaeRysVw==:"
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(1_757)
    expect(bytesToHex(sha256(base))).toBe(
      "0x3a91fe427193f0b67c5855b7c107a9b1d8144374c1518df9f5c913978032b66b"
    )
    expect(bytesToHex(signature)).toBe(
      "0x106ebf9a0c32921ed7a40437ffe1b1749e892b19f5cb8343995db3efea6980dd09ba30306a52426782168e44001fdd333f40c07f2e7031d74483449a791cac57"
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

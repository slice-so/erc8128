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
  hashDelegationLink,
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
    expect(hashDelegationLink({ grant: p0Grant })).toBe(
      "0x6efcb573079de13397aaf245590635a800c19f18b496e9a1e73bdab52464c45a"
    )
    const encoded = encodeDelegationLink(p0)
    expect(encoded).toHaveLength(365)
    expect(btoa(String.fromCharCode(...encoded))).toBe(
      "jXgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVhB9eDdlFwgNjPzGq6APMTjbQLCB6mo2FtvRdUj5KT9fTpEPUVH8T7mabiUKgaRUA3V9H84itGPJRhBfAgCqZ10bxs="
    )
    expect(decodeDelegationLink(encoded)).toEqual(p0)
  })

  test("hashes a JWK-issued grant in its inherited Ethereum domain", () => {
    expect(() => hashDelegationLink({ grant: q2Grant })).toThrow(
      "Revocation Account"
    )
    expect(hashDelegationLink({ grant: q2Grant }, root)).toBe(
      "0x4b09fb51511a15147254c92ff1b19110c0a9781a087858e21f3736ad1d360c64"
    )
    const message = getDelegationProofMessage({ grant: q2Grant }, root)
    expect(message).toHaveLength(66)
    expect(bytesToHex(message)).toBe(
      "0x19019d7724515f1b13cd46ed999b82be3fc89b3227ee4810cfb6909e70644f9501832a63da98a17b17ec232c258e19cada608f486c4761762ec75178f7d961cee027"
    )
    expect(keccak256(message)).toBe(
      hashDelegationLink({ grant: q2Grant }, root)
    )
    expect(encodeDelegationLink(q2)).toHaveLength(344)
    expect(encodeDelegationLink(q2)[0]).toBe(0x8c)
  })

  test("verifies the fixed P-256 child proof over B, rejecting digest input", async () => {
    const message = hexToBytes(
      "0x19019d7724515f1b13cd46ed999b82be3fc89b3227ee4810cfb6909e70644f950183eeea2bd882bbf5e832a0ad2b791c7abc66471356a9a6e9fe92cbb5dcd6a0a2ea"
    )
    const signature = hexToBytes(
      "0x1c918f615e55db07cb13b281b85b53f961439faf16fc68b70fef9f4b32ea21e327ee795aa35dcb4eebc5a42622e8ae35c69865d266a9343e6d13270e88b26311"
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
        parentGrantHash: hashDelegationLink({ grant: p0Grant })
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
    expect(() =>
      hashDelegationLink({ grant: p0Grant }, { ...root, chainId: 10 })
    ).toThrow()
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
        parentGrantHash: hashDelegationLink({ grant: p0Grant })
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
      "request=:KOdLdRQExcV69dqthX62xdHGymPgBIl5UUfMuag86ngC6miYZ2677uxQGstwlGepgcIgRxpL9nykB+NcVJff4w==:"
    )
    expect(btoa(String.fromCharCode(...encodeDelegationLink(p0)))).toBe(
      p0Base64
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(899)
    expect(bytesToHex(sha256(base))).toBe(
      "0xeb12ceaecdb07828bfad1932f8c1723163a124aa8182bb5ce38b0cc5b24142ce"
    )
    expect(bytesToHex(signature)).toBe(
      "0x28e74b751404c5c57af5daad857eb6c5d1c6ca63e00489795147ccb9a83cea7802ea6898676ebbeeec501acb709467a981c220471a4bf67ca407e35c5497dfe3"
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
        "0xeeea2bd882bbf5e832a0ad2b791c7abc66471356a9a6e9fe92cbb5dcd6a0a2ea"
      )
    )
    expect(
      hashTypedData(getDelegationTypedData({ grant: q1Grant }, root))
    ).toBe("0xdebafd58bd7dd17df92616f8f7d4ae609b6a3601d8ab543803bd66ee1b8baa35")
    expect(
      btoa(String.fromCharCode(...encodeDelegationLink(q2, q1Grant)))
    ).toBe(q2Base64)
    // Revocation handles: Root's namespace, keccak256(parentGrantHash || id).
    expect(resolveDelegationRevocations({ links: [p0, q1, q2] })).toEqual([
      { revocationAccount: root, registryHandle: p0Grant.id },
      {
        revocationAccount: root,
        registryHandle:
          "0xede7be5f75dbbd806fdae0a4a116f7eb9a1859d3a89b9fffdf4a5b265b3c5ee3"
      },
      {
        revocationAccount: root,
        registryHandle:
          "0xd714daf3301f7b5db6fa8267217b068b405c8c0eaca03d50aaac22c69931fd97"
      }
    ])

    const request = vectorRequest(
      `g0=:${p0Base64}:, g1=:${q1Base64}:, g2=:${q2Base64}:`,
      'request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="ZmZmZmZmZmZmZmZmZmZmZg";keyid="urn:ietf:params:oauth:jwk-thumbprint:sha-256:dua6RYkNcqxX7xRiMQ5XZyMedBizg7y9jkqbcMKgldM";tag="erc8128-delegated"',
      "request=:8iABvj7qsOz6dx5/f5nYsMaZjn32Mm5qA/e0kGbb8S/4kVvJRloFqfR3XkYRIG85Qp+Rod2CbyZxus3exz6InQ==:"
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(1_757)
    expect(bytesToHex(sha256(base))).toBe(
      "0xea624dee3ecae45f777c7cd646f4f5927b73217efd7d4a739b6020d263af0345"
    )
    expect(bytesToHex(signature)).toBe(
      "0xf22001be3eeab0ecfa771e7f7f99d8b0c6998e7df6326e6a03f7b49066dbf12ff8915bc9465a05a9f4775e4611206f39429f91a1dd826f2671bacddec73e889d"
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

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
      "0xc09d7f9eccfeeb77e98b5aaf8aa11e9e2ed06e1a9ab5c5e9f3e5779193baaee7"
    )
    const encoded = encodeDelegationLink(p0)
    expect(encoded).toHaveLength(365)
    expect(btoa(String.fromCharCode(...encoded))).toBe(
      "jXgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVhBvaZ3/YwE+/o+mkBmU0Qj+hK1fZApnh2JtKSN/gJLs7JcN7I522Pxy+fWXo2WYPAa7PiIYwlhxACUYaPzT0lRchw="
    )
    expect(decodeDelegationLink(encoded)).toEqual(p0)
  })

  test("hashes a JWK-issued grant in its inherited Ethereum domain", () => {
    expect(() => hashDelegation(q2Grant)).toThrow("Revocation Account")
    expect(hashDelegation(q2Grant, root)).toBe(
      "0xf9c4c0cacc5ef8dd6219bbb9ab0c58aa4a5a6555e38ae205a7e478c4a34df1a9"
    )
    const message = getDelegationProofMessage(q2Grant, root)
    expect(message).toHaveLength(66)
    expect(bytesToHex(message)).toBe(
      "0x1901bfa3ef2ffa516b4a513d3dc11b82f54744ff269a42a518551a62fd138e3c34d4a5ea651f9fbd8c56216567bf925c12e9bbdc7c641d741bb26d487d06a86cc11f"
    )
    expect(keccak256(message)).toBe(hashDelegation(q2Grant, root))
    expect(encodeDelegationLink(q2)).toHaveLength(344)
    expect(encodeDelegationLink(q2)[0]).toBe(0x8c)
  })

  test("verifies the fixed P-256 child proof over B, rejecting digest input", async () => {
    const message = hexToBytes(
      "0x1901bfa3ef2ffa516b4a513d3dc11b82f54744ff269a42a518551a62fd138e3c34d425ae5b1b46904e81bc8f8546d77237f428bb59db61d0eb01723f5792d7e03586"
    )
    const signature = hexToBytes(
      "0xdb6f273f6fd54e16f4ac0a7a0c316dc727c7403d6feaff6b2d67f44788b4081543aa41e76142a8bcbb733a30a6a7bb4fb7bf8d541ea9d540d6b2f48fcd3c6000"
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
        principal: "delegated",
        delegation: {
          requiredScopes: ["resource:read"],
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
      "request=:vFwYha1yhscOVgpuZ2Jsy70nIvWCMOi18ux9pwvMPnkFXsNVs/WvON8OJEsi8OnHOH0nRU7xRyIvRNF5jb2I3w==:"
    )
    expect(btoa(String.fromCharCode(...encodeDelegationLink(p0)))).toBe(
      p0Base64
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(899)
    expect(bytesToHex(sha256(base))).toBe(
      "0x5cb1ff63aaf83a59e89993d367dc5c0a8fa19cc55b3e7e91c6535242e2362eac"
    )
    expect(bytesToHex(signature)).toBe(
      "0xbc5c1885ad7286c70e560a6e67626ccbbd2722f58230e8b5f2ec7da70bcc3e79055ec355b3f5af38df0e244b22f0e9c7387d27454ef147222f44d1798dbd88df"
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
        "0x25ae5b1b46904e81bc8f8546d77237f428bb59db61d0eb01723f5792d7e03586"
      )
    )
    expect(hashTypedData(getDelegationTypedData(q1Grant, root))).toBe(
      "0x86914d13882258958311e14ce6b87dbdfde260f6dc5abf9cd23095b6adfeecda"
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
          "0x744d35239d3d09fc0f9946a2750980c8a0a7a922ebb3a2d5cdfab683c139bb33"
      },
      {
        revocationAccount: root,
        registryHandle:
          "0x7dea78e742289b1efc793f1e899bae544a89c10f66933b3b322289a880c2e4c5"
      }
    ])

    const request = vectorRequest(
      `g0=:${p0Base64}:, g1=:${q1Base64}:, g2=:${q2Base64}:`,
      'request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="ZmZmZmZmZmZmZmZmZmZmZg";keyid="urn:ietf:params:oauth:jwk-thumbprint:sha-256:dua6RYkNcqxX7xRiMQ5XZyMedBizg7y9jkqbcMKgldM";tag="erc8128-delegated"',
      "request=:4JdBVuBIMSS5ZLSCNVr+f1+kKF8q4SNqtgFez6EKkt9NQrlkVKtxuhPBbtkUiHQatb9/HAwRyEgUvTFc7jHbIA==:"
    )
    const { base, signature } = signedParts(request)
    expect(base).toHaveLength(1_757)
    expect(bytesToHex(sha256(base))).toBe(
      "0x38c7135dd581d55bb9ecde979eb04cd96ced739509b0e0293af82e65c71c009a"
    )
    expect(bytesToHex(signature)).toBe(
      "0xe0974156e0483124b964b482355afe7f5fa4285f2ae1236ab6015ecfa10a92df4d42b96454ab71ba13c16ed91488741ab5bf7f1c0c11c84814bd315cee31db20"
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

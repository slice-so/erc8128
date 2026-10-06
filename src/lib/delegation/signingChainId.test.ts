import { describe, expect, test } from "bun:test"
import { sha256 } from "@noble/hashes/sha2.js"
import { concatHex, keccak256, recoverAddress } from "viem"
import { privateKeyToAccount } from "viem/accounts"
import { BoundedMemoryNonceStore } from "../../stores"
import type {
  DelegationLink,
  DelegationStatusContext,
  RegisteredDelegateSigner,
  VerifyDigestFn
} from "../../types"
import { verifyRequest } from "../../verify"
import { Erc8128Error } from "../Erc8128Error"
import { createSignatureBaseMinimal } from "../engine/createSignatureBase"
import {
  parseSignatureHeader,
  parseSignatureInputHeader
} from "../engine/createSignatureInput"
import { base64Decode, base64Encode, bytesToHex } from "../utilities"
import { buildDelegationGrant } from "./createDelegationGrant"
import { createDelegatedSignerClient } from "./delegatedSignerClient"
import { resolveDelegationChain } from "./delegationChain"
import {
  decodeDelegationLink,
  encodeDelegationLink,
  formatDelegationField,
  getDelegationProofMessage,
  getDelegationTypedData,
  hashDelegationLink,
  parseDelegationField
} from "./delegationField"
import {
  p0,
  q2,
  s0,
  s0Base64,
  s0Grant,
  s1,
  s1Base64,
  s1Grant
} from "./profileFixtures"
import { resolveDelegationRevocations } from "./revocation"

const rootAccount = privateKeyToAccount(`0x${"2".padStart(64, "0")}`)
const root = {
  chainId: 1,
  address: "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"
} as const
const leafId =
  "urn:ietf:params:oauth:jwk-thumbprint:sha-256:dua6RYkNcqxX7xRiMQ5XZyMedBizg7y9jkqbcMKgldM"
const digestS0 =
  "0x6a2cf5df856be80c8e276d899aece180d18dc3e1a0f57206d01f55e0dee78bf4"
// The same grant's digest in the Revocation Account's domain, which a tool
// ignoring the signing chain ID would compute.
const digestS0IssuerChain =
  "0x4b4056a99ce5d91023a7cf3b7232e0424d5dcc054d3b173f161b50c3d2bc8ba2"
const digestS1 =
  "0x84476e5c6e12edc40865945a5fa44705eb65ccdd89996dd7a07c0b9376f704dc"
const registryHandleS1 =
  "0x1bb9197a895a0d31e68b51a3213603375dc761c5fc4f6648a861a587f03fc245"

const errorCode = (run: () => unknown) => {
  try {
    run()
  } catch (error) {
    return error instanceof Erc8128Error ? error.code : "unexpected"
  }
  return "none"
}
const base64Bytes = (value: string) => {
  const bytes = base64Decode(value)
  if (bytes === null) throw new Error("Invalid base64.")
  return bytes
}

/** A public ERC-8395 fixture P-256 key, by its private scalar. */
const p256Signer = async (
  delegate: string,
  scalar: number
): Promise<RegisteredDelegateSigner> => {
  const d = new Uint8Array(32)
  d[31] = scalar
  const key = await crypto.subtle.importKey(
    "jwk",
    { ...JSON.parse(delegate), d: Buffer.from(d).toString("base64url") },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  )
  return {
    delegateProfile: "ecdsa-p256-sha256",
    delegate,
    sign: async (message) =>
      new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          key,
          new Uint8Array(message)
        )
      )
  }
}

// ERC-8395 test-vectors.md, "Signing chain ID vector".
const vectorRequest = (field: string) =>
  new Request("https://api.example/resource?x=1", {
    headers: {
      "erc-8128-delegation": field,
      "signature-input": `request=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;nonce="d3d3d3d3d3d3d3d3d3d3dw";keyid="${leafId}";tag="erc8128-delegated"`,
      signature:
        "request=:MZ3SIJmjSnZFONX+xslZ6K+8OM5vuBJrYPNlhl1SYaIEG8ahL2Kg9jHCYyQsPhQ+vRzdnVK58gkyy/AluCuy+Q==:"
    }
  })
const verifyVector = (
  request: Request,
  options: {
    onDigest?: (input: Parameters<VerifyDigestFn>[0]) => void
    onStatuses?: (contexts: readonly DelegationStatusContext[]) => void
  } = {}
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
          options.onStatuses?.(contexts)
          return contexts.map(() => "valid" as const)
        }
      }
    },
    verifyDigest: async (input) => {
      options.onDigest?.(input)
      return (
        (
          await recoverAddress({
            hash: input.digest,
            signature: input.signature
          })
        ).toLowerCase() === input.address.toLowerCase()
      )
    },
    verifyMessage: () => false
  })
const field = (links: readonly DelegationLink[]) =>
  formatDelegationField({ links: [...links] })

describe("signing chain ID", () => {
  test("matches the signing-chain grant vector", async () => {
    const typedData = getDelegationTypedData(s0)
    expect(typedData.domain.chainId).toBe(8453)
    expect(bytesToHex(getDelegationProofMessage(s0))).toBe(
      "0x1901a3ccc041bd122e59e3ce3698c39db45959a6c31f7b5b3c50b9ee8d9a3529cddf9932df75f46995b3168ef2f95efbb9328dd38baa74f2b6cefcabfbd73d4e49d8"
    )
    expect(hashDelegationLink(s0)).toBe(digestS0)
    expect(hashDelegationLink({ grant: s0Grant })).toBe(digestS0IssuerChain)
    expect(await rootAccount.signTypedData(typedData)).toBe(s0.signature)

    const encoded = encodeDelegationLink(s0)
    expect(encoded).toHaveLength(368)
    // A root with a signing chain ID has 14 elements; it precedes the signature.
    expect(encoded[0]).toBe(0x8e)
    expect(base64Encode(encoded)).toBe(s0Base64)
    expect(decodeDelegationLink(encoded)).toEqual(s0)
    expect(encodeDelegationLink({ ...s0, signingChainId: undefined })[0]).toBe(
      0x8d
    )
  })

  test("hashes a JWK child's parent digest and handle in the parent's own domain", () => {
    expect(s1Grant.parentGrantHash).toBe(digestS0)
    expect(hashDelegationLink(s1, root)).toBe(digestS1)
    expect(base64Encode(encodeDelegationLink(s1, s0Grant))).toBe(s1Base64)
    const parsed = parseDelegationField(field([s0, s1]))
    expect(parsed.chain.links).toEqual([s0, s1])
    expect(resolveDelegationChain(parsed).grantDigests).toEqual([
      digestS0,
      digestS1
    ])
    expect(resolveDelegationRevocations(parsed.chain)).toEqual([
      { revocationAccount: root, registryHandle: s0Grant.id },
      { revocationAccount: root, registryHandle: registryHandleS1 }
    ])
    expect(registryHandleS1).toBe(keccak256(concatHex([digestS0, s1Grant.id])))
    // A handle derived from the issuer-chain digest names no grant.
    expect(keccak256(concatHex([digestS0IssuerChain, s1Grant.id]))).not.toBe(
      registryHandleS1
    )
    // A child bound to that digest instead breaks continuity.
    expect(() =>
      resolveDelegationChain(
        parseDelegationField(
          field([
            s0,
            {
              ...s1,
              grant: { ...s1Grant, parentGrantHash: digestS0IssuerChain }
            }
          ])
        )
      )
    ).toThrow("continuity")
  })

  test("executes the signing-chain request vector against the issuer's chain", async () => {
    const request = vectorRequest(`g0=:${s0Base64}:, g1=:${s1Base64}:`)
    const input = parseSignatureInputHeader(
      request.headers.get("signature-input") ?? ""
    )[0]
    if (input === undefined) throw new Error("Missing vector candidate.")
    const base = createSignatureBaseMinimal({
      request,
      components: input.components,
      signatureParamsValue: input.signatureParamsValue
    })
    expect(base).toHaveLength(1_370)
    expect(bytesToHex(sha256(base))).toBe(
      "0xc04c5f91a65391d934516e4094b432c11a16ddd1d65e78cddce5740d1e4b0c05"
    )
    expect(
      bytesToHex(
        base64Bytes(
          parseSignatureHeader(request.headers.get("signature") ?? "").get(
            "request"
          ) ?? ""
        )
      )
    ).toBe(
      "0x319dd22099a34a764538d5fec6c959e8afbc38ce6fb8126b60f365865d5261a2041bc6a12f62a0f631c263242c3e143ebd1cdd9d52b9f20932cbf025b82bb2f9"
    )
    const digests: Parameters<VerifyDigestFn>[0][] = []
    let contexts: readonly DelegationStatusContext[] = []
    expect(
      await verifyVector(request, {
        onDigest: (checked) => digests.push(checked),
        onStatuses: (checked) => {
          contexts = checked
        }
      })
    ).toMatchObject({
      ok: true,
      delegated: true,
      principal: root,
      signer: { keyid: leafId },
      delegationIds: [s0Grant.id, s1Grant.id]
    })
    // The account check and registry reads use the issuer's chain, never 8453.
    expect(digests).toEqual([
      {
        address: root.address,
        chainId: 1,
        digest: digestS0,
        signature: s0.signature
      }
    ])
    expect(
      contexts.map(({ revocationAccount, registryHandle }) => ({
        revocationAccount,
        registryHandle
      }))
    ).toEqual([
      { revocationAccount: root, registryHandle: s0Grant.id },
      { revocationAccount: root, registryHandle: registryHandleS1 }
    ])
  })

  test("binds the signing chain ID through the domain", async () => {
    const delegateC = await p256Signer(s0Grant.delegate, 6)
    const leaf = await p256Signer(s1Grant.delegate, 8)
    // Only the root's domain chain changes: the child and request are re-signed.
    const verifyWithRoot = async (parent: DelegationLink) => {
      const grant = { ...s1Grant, parentGrantHash: hashDelegationLink(parent) }
      const child = {
        grant,
        signature: bytesToHex(
          await delegateC.sign(getDelegationProofMessage({ grant }, root))
        )
      }
      return verifyVector(
        await createDelegatedSignerClient(leaf, {
          links: [parent, child]
        }).signRequest("https://api.example/resource?x=1", {
          created: 1_700_000_000,
          expires: 1_700_000_060,
          nonce: "d3d3d3d3d3d3d3d3d3d3dw"
        })
      )
    }
    expect(await verifyWithRoot(s0)).toMatchObject({ ok: true })
    for (const signingChainId of [undefined, 10]) {
      expect(await verifyWithRoot({ ...s0, signingChainId })).toMatchObject({
        ok: false,
        reason: "bad_grant_signature"
      })
    }
  })

  test("rejects a signing chain ID that is non-canonical or not a positive integer", async () => {
    // The Revocation Account's chain is omitted, never encoded.
    expect(
      errorCode(() => encodeDelegationLink({ ...s0, signingChainId: 1 }))
    ).toBe("PARSE_ERROR")
    for (const signingChainId of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])
      expect(
        errorCode(() => hashDelegationLink({ ...s0, signingChainId }))
      ).toBe("PARSE_ERROR")
    const bytes = base64Bytes(s0Base64)
    // 8453 is the three bytes 0x19 0x21 0x05 before the 65-byte signature.
    const offset = bytes.length - 2 - 65 - 3
    expect([...bytes.slice(offset, offset + 3)]).toEqual([0x19, 0x21, 0x05])
    const withChain = (head: number[]) =>
      Uint8Array.from([
        ...bytes.slice(0, offset),
        ...head,
        ...bytes.slice(offset + 3)
      ])
    expect(errorCode(() => decodeDelegationLink(withChain([0x01])))).toBe(
      "PARSE_ERROR"
    )
    expect(errorCode(() => decodeDelegationLink(withChain([0x00])))).toBe(
      "PARSE_ERROR"
    )
    // A non-shortest head for 8453 is not canonical CBOR.
    expect(
      errorCode(() =>
        decodeDelegationLink(withChain([0x1a, 0x00, 0x00, 0x21, 0x05]))
      )
    ).toBe("PARSE_ERROR")
    expect(
      await verifyVector(
        vectorRequest(
          `g0=:${base64Encode(withChain([0x01]))}:, g1=:${s1Base64}:`
        )
      )
    ).toMatchObject({ ok: false, reason: "bad_delegation_field" })
  })

  test("builds the canonical link from the chain the wallet signs on", () => {
    const args = {
      issuer: root,
      delegate: s0Grant.delegate,
      audiencePermissions: s0Grant.audiencePermissions,
      id: s0Grant.id,
      epoch: s0Grant.epoch,
      validAfter: s0Grant.validAfter,
      validUntil: s0Grant.validUntil,
      maxRequestValiditySeconds: s0Grant.maxRequestValiditySeconds,
      remainingDelegations: s0Grant.remainingDelegations,
      delegateProfile: s0Grant.delegateProfile,
      requireNonReplayable: s0Grant.requireNonReplayable,
      requiredComponents: [{ name: "@authority" }]
    } as const
    const onBase = buildDelegationGrant({ ...args, signingChainId: 8453 })
    expect(onBase).toMatchObject({ grant: s0Grant, signingChainId: 8453 })
    expect(onBase.typedData.domain.chainId).toBe(8453)
    expect(onBase.digest).toBe(digestS0)
    for (const signingChainId of [undefined, 1]) {
      const onIssuerChain = buildDelegationGrant({ ...args, signingChainId })
      expect("signingChainId" in onIssuerChain).toBe(false)
      expect(onIssuerChain.typedData.domain.chainId).toBe(1)
      expect(onIssuerChain.digest).toBe(digestS0IssuerChain)
    }
  })

  test("a JWK-issued child may carry a signing chain ID distinct from the chain it inherits", () => {
    const child: DelegationLink = {
      ...q2,
      grant: {
        ...s1Grant,
        id: `0x${"88".repeat(32)}`,
        parentGrantHash: hashDelegationLink(p0)
      },
      signingChainId: 10
    }
    expect(errorCode(() => encodeDelegationLink(child, p0.grant))).toBe(
      "PARSE_ERROR"
    )
    expect(encodeDelegationLink(child, p0.grant, root)[0]).toBe(0x8d)
    expect(
      errorCode(() =>
        encodeDelegationLink({ ...child, signingChainId: 1 }, p0.grant, root)
      )
    ).toBe("PARSE_ERROR")
    const parsed = parseDelegationField(field([p0, child]))
    expect(parsed.chain.links).toEqual([p0, child])
    expect(resolveDelegationChain(parsed).grantDigests[1]).toBe(
      hashDelegationLink(child, root)
    )
    expect(hashDelegationLink(child, root)).not.toBe(
      hashDelegationLink({ grant: child.grant }, root)
    )
    expect(
      errorCode(() =>
        parseDelegationField(field([p0, { ...child, signingChainId: 1 }]))
      )
    ).toBe("PARSE_ERROR")
  })
})

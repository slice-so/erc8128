import { describe, expect, test } from "bun:test"
import { keccak256 } from "viem"
import { bytesToHex, hexToBytes } from "../utilities"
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
  hashDelegation,
  parseDelegationField
} from "./delegationField"
import { p0, p0Grant, q2, q2Grant } from "./profileFixtures"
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
      "0xbe508e65e9c33e5b6f37aa6de0761f5fe83fb5d3f9a57756b67749a4127e1154"
    )
    const encoded = encodeDelegationLink(p0)
    expect(encoded).toHaveLength(364)
    expect(btoa(String.fromCharCode(...encoded))).toBe(
      "jngzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2Bc2h0dHBzOi8vYXBpLmV4YW1wbGVYIDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzBxplU+0YGmVT/xAYPAJxZWNkc2EtcDI1Ni1zaGEyNTb1gWpAYXV0aG9yaXR5gW1yZXNvdXJjZTpyZWFkWEE2y61rJE6QDhSVgMGZ1vDVFcVhSUzoifO0kUD5CH5saGtnLwrSgUBUaPePxr5IYN4FquyKp6oHXgHX4yUUNhz5Gw=="
    )
    expect(decodeDelegationLink(encoded)).toEqual(p0)
  })

  test("hashes a JWK-issued grant in its inherited Ethereum domain", () => {
    expect(() => hashDelegation(q2Grant)).toThrow("Revocation Account")
    expect(hashDelegation(q2Grant, root)).toBe(
      "0x931a559caf5d5ac4c214f55f75d08307e304584b340992ee5349bb9923d94c48"
    )
    const message = getDelegationProofMessage(q2Grant, root)
    expect(message).toHaveLength(66)
    expect(bytesToHex(message)).toBe(
      "0x1901e75cfb820d01daf33b6457696c96272bcf1383d1e3b6da5d7ee1e9e993a5ce738220184f27ca867b581b9d5d759f5af54d4850607ebb998b65bf10d6bb1ac31c"
    )
    expect(keccak256(message)).toBe(hashDelegation(q2Grant, root))
    expect(encodeDelegationLink(q2)).toHaveLength(343)
    expect(encodeDelegationLink(q2)[0]).toBe(0x8d)
  })

  test("verifies the published P-256 child proof over B, rejecting digest input", async () => {
    const message = hexToBytes(
      "0x1901e75cfb820d01daf33b6457696c96272bcf1383d1e3b6da5d7ee1e9e993a5ce73c51d7e2baee82dbf2d96cd0d968030e97964aa8b336cd5a669930f2c51085c84"
    )
    const signature = hexToBytes(
      "0xa32ba27b7d0ba6dcea80ae8ddf0c763bd5e9231d13071d335adb332cb45e8928add73b64857c480947ba0fda0783b233841f93f191935a501aeca0cfba2d45bb"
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

  test("empty child permissions remove authority and delegation depth must decrease", () => {
    const child = {
      ...q2,
      grant: {
        ...q2Grant,
        issuer: p0Id,
        permissions: [],
        parentGrantHash: hashDelegation(p0Grant)
      }
    }
    const parse = () =>
      parseDelegationField(formatDelegationField({ links: [p0, child] }))
    expect(resolveDelegationChain(parse()).effectivePermissions).toEqual([])
    child.grant.remainingDelegations = p0Grant.remainingDelegations
    expect(() => resolveDelegationChain(parse())).toThrow("broadens")
  })
})

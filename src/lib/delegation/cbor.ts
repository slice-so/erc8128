import type {
  AudiencePermission,
  DecodedDelegationParent,
  Delegation,
  DelegationLink,
  Hex
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { parseKeyId } from "../keyId"
import { bytesToHex, hexToBytes } from "../utilities"
import { isEthereumDelegateProfile } from "./delegateProfile"
import {
  MAX_DELEGATION_ARRAY_ENTRIES,
  MAX_DELEGATION_JWK_BYTES,
  MAX_DELEGATION_LINK_BYTES,
  MAX_DELEGATION_PERMISSION_TOKENS,
  MAX_DELEGATION_STRING_BYTES,
  ZERO_DELEGATION_PARENT
} from "./limits"

const UINT32_MAX = 0xffff_ffffn
const MAX_SAFE_INTEGER = BigInt(Number.MAX_SAFE_INTEGER)
const textDecoder = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true
})
const textEncoder = new TextEncoder()

class LinkEncoder {
  readonly chunks: Uint8Array[] = []
  length = 0

  append(bytes: Uint8Array): void {
    if (this.length + bytes.length > MAX_DELEGATION_LINK_BYTES) {
      throw tooLarge("Delegation Link is too large.")
    }
    this.chunks.push(bytes)
    this.length += bytes.length
  }

  finish(): Uint8Array {
    const output = new Uint8Array(this.length)
    let offset = 0
    for (const chunk of this.chunks) {
      output.set(chunk, offset)
      offset += chunk.length
    }
    return output
  }
}

class LinkDecoder {
  offset = 0

  constructor(readonly bytes: Uint8Array) {
    if (bytes.length > MAX_DELEGATION_LINK_BYTES) {
      throw tooLarge("Delegation Link is too large.")
    }
  }

  readArrayLength(maximum: number, name: string): number {
    const length = this.readHead(4, name)
    if (length > BigInt(maximum)) {
      throw tooLarge(`${name} has too many entries.`)
    }
    return Number(length)
  }

  readBoolean(name: string): boolean {
    const initial = this.readInitial(name)
    if (initial === 0xf4) return false
    if (initial === 0xf5) return true
    throw parseError(`${name} must be Boolean.`)
  }

  readBytes(name: string, expectedLength?: number): Uint8Array {
    const length = this.readHead(2, name)
    this.assertRemaining(length, name)
    if (expectedLength !== undefined && length !== BigInt(expectedLength)) {
      throw parseError(`${name} must contain exactly ${expectedLength} bytes.`)
    }
    const size = Number(length)
    const value = this.bytes.slice(this.offset, this.offset + size)
    this.offset += size
    return value
  }

  readString(name: string, maximum = MAX_DELEGATION_STRING_BYTES): string {
    const length = this.readHead(3, name)
    this.assertRemaining(length, name)
    if (length > BigInt(maximum)) {
      throw tooLarge(`${name} String is too large.`)
    }
    const size = Number(length)
    const value = this.bytes.subarray(this.offset, this.offset + size)
    this.offset += size
    try {
      return textDecoder.decode(value)
    } catch {
      throw parseError(`${name} contains malformed UTF-8.`)
    }
  }

  readStringArray(
    name: string,
    maximum = MAX_DELEGATION_ARRAY_ENTRIES
  ): string[] {
    const length = this.readArrayLength(maximum, name)
    const values: string[] = []
    for (let index = 0; index < length; index += 1) {
      values.push(this.readString(name))
    }
    return values
  }

  /** Each entry is the two-element array [audience, [token, ...]]. */
  readAudiencePermissions(): AudiencePermission[] {
    const length = this.readArrayLength(
      MAX_DELEGATION_ARRAY_ENTRIES,
      "audiencePermissions"
    )
    const entries: AudiencePermission[] = []
    let tokens = 0
    for (let index = 0; index < length; index += 1) {
      if (this.readHead(4, "audiencePermissions entry") !== 2n) {
        throw parseError(
          "audiencePermissions entries must contain an audience and its permissions."
        )
      }
      const audience = this.readString("audience")
      const permissions = this.readStringArray(
        "permissions",
        MAX_DELEGATION_PERMISSION_TOKENS - tokens
      )
      tokens += permissions.length
      entries.push({ audience, permissions })
    }
    return entries
  }

  readUint(name: string, maximum = MAX_SAFE_INTEGER): number {
    const value = this.readHead(0, name)
    if (value > maximum) {
      throw parseError(`${name} is outside its supported integer range.`)
    }
    return Number(value)
  }

  private assertRemaining(length: bigint, name: string): void {
    if (length > BigInt(this.bytes.length - this.offset)) {
      throw parseError(`${name} payload is truncated.`)
    }
  }

  private readHead(expectedMajorType: number, name: string): bigint {
    const initial = this.readInitial(name)
    const majorType = initial >> 5
    const additionalInformation = initial & 0x1f
    if (majorType !== expectedMajorType) {
      throw parseError(`${name} has an unsupported CBOR type.`)
    }
    if (additionalInformation < 24) return BigInt(additionalInformation)
    if (additionalInformation === 31) {
      throw parseError("Indefinite-length CBOR is forbidden.")
    }
    if (additionalInformation > 27) {
      throw parseError("Reserved CBOR additional information is forbidden.")
    }
    const byteLength = 1 << (additionalInformation - 24)
    if (this.offset + byteLength > this.bytes.length) {
      throw parseError(`${name} head is truncated.`)
    }
    let value = 0n
    for (let index = 0; index < byteLength; index += 1) {
      value = (value << 8n) | BigInt(this.bytes[this.offset + index] ?? 0)
    }
    this.offset += byteLength
    const shortestMinimum = [24n, 0x100n, 0x1_0000n, 0x1_0000_0000n][
      additionalInformation - 24
    ]
    if (shortestMinimum === undefined || value < shortestMinimum) {
      throw parseError("CBOR heads must use the shortest form.")
    }
    return value
  }

  private readInitial(name: string): number {
    const value = this.bytes[this.offset]
    if (value === undefined) throw parseError(`${name} is truncated.`)
    this.offset += 1
    return value
  }
}

function encodeHead(majorType: number, value: bigint): Uint8Array {
  if (value < 24n) return Uint8Array.of((majorType << 5) | Number(value))
  const byteLength =
    value <= 0xffn ? 1 : value <= 0xffffn ? 2 : value <= UINT32_MAX ? 4 : 8
  const output = new Uint8Array(1 + byteLength)
  output[0] = (majorType << 5) | (23 + Math.log2(byteLength) + 1)
  let remaining = value
  for (let index = output.length - 1; index > 0; index -= 1) {
    output[index] = Number(remaining & 0xffn)
    remaining >>= 8n
  }
  return output
}

function appendBytes(encoder: LinkEncoder, bytes: Uint8Array): void {
  encoder.append(encodeHead(2, BigInt(bytes.length)))
  encoder.append(bytes)
}

function appendString(
  encoder: LinkEncoder,
  value: string,
  maximum = MAX_DELEGATION_STRING_BYTES
): void {
  if (!value.isWellFormed()) {
    throw parseError("Delegation strings must contain well-formed Unicode.")
  }
  const bytes = textEncoder.encode(value)
  if (bytes.length > maximum) {
    throw tooLarge("Delegation String is too large.")
  }
  encoder.append(encodeHead(3, BigInt(bytes.length)))
  encoder.append(bytes)
}

function appendStringArray(
  encoder: LinkEncoder,
  values: readonly string[],
  maximum = MAX_DELEGATION_ARRAY_ENTRIES
): void {
  if (values.length > maximum) {
    throw tooLarge("Delegation Array has too many entries.")
  }
  encoder.append(encodeHead(4, BigInt(values.length)))
  for (const value of values) appendString(encoder, value)
}

function appendAudiencePermissions(
  encoder: LinkEncoder,
  entries: readonly AudiencePermission[]
): void {
  if (entries.length > MAX_DELEGATION_ARRAY_ENTRIES) {
    throw tooLarge("Delegation audiencePermissions have too many entries.")
  }
  encoder.append(encodeHead(4, BigInt(entries.length)))
  let tokens = 0
  for (const entry of entries) {
    tokens += entry.permissions.length
    if (tokens > MAX_DELEGATION_PERMISSION_TOKENS) {
      throw tooLarge("Delegation audiencePermissions have too many tokens.")
    }
    encoder.append(encodeHead(4, 2n))
    appendString(encoder, entry.audience)
    appendStringArray(
      encoder,
      entry.permissions,
      MAX_DELEGATION_PERMISSION_TOKENS
    )
  }
}

function appendUint(encoder: LinkEncoder, value: number): void {
  encoder.append(encodeHead(0, BigInt(value)))
}

export function encodeDelegationLinkCbor(
  link: DelegationLink,
  parent?: Delegation
): Uint8Array {
  const { grant } = link
  const encoder = new LinkEncoder()
  const root =
    parent === undefined && grant.parentGrantHash === ZERO_DELEGATION_PARENT
  const ethereumIssuer =
    parent === undefined
      ? parseKeyId(grant.issuer) !== null
      : isEthereumDelegateProfile(parent.delegateProfile)
  const signingChain = link.signingChainId === undefined ? 0 : 1
  encoder.append(
    encodeHead(4, BigInt((root || ethereumIssuer ? 13 : 12) + signingChain))
  )
  if (root) appendString(encoder, grant.issuer)
  appendString(
    encoder,
    grant.delegate,
    isEthereumDelegateProfile(grant.delegateProfile)
      ? MAX_DELEGATION_STRING_BYTES
      : MAX_DELEGATION_JWK_BYTES
  )
  appendAudiencePermissions(encoder, grant.audiencePermissions)
  appendBytes(encoder, hexToBytes(grant.id))
  if (ethereumIssuer) appendUint(encoder, grant.epoch)
  appendUint(encoder, grant.validAfter)
  appendUint(encoder, grant.validUntil)
  appendUint(encoder, grant.maxRequestValiditySeconds)
  appendUint(encoder, grant.remainingDelegations)
  appendString(encoder, grant.delegateProfile)
  encoder.append(Uint8Array.of(grant.requireNonReplayable ? 0xf5 : 0xf4))
  appendStringArray(encoder, grant.requiredComponents)
  if (!root) appendBytes(encoder, hexToBytes(grant.parentGrantHash))
  if (link.signingChainId !== undefined)
    appendUint(encoder, link.signingChainId)
  appendBytes(encoder, hexToBytes(link.signature))
  return encoder.finish()
}

export function decodeDelegationLinkCbor(
  bytes: Uint8Array,
  parent?: DecodedDelegationParent
): DelegationLink {
  const decoder = new LinkDecoder(bytes)
  const ethereumIssuer =
    parent === undefined ||
    isEthereumDelegateProfile(parent.grant.delegateProfile)
  // One more element is the optional signing chain ID.
  const elementCount = ethereumIssuer ? 13 : 12
  const length = decoder.readArrayLength(
    MAX_DELEGATION_ARRAY_ENTRIES,
    "Delegation Link"
  )
  if (length !== elementCount && length !== elementCount + 1) {
    throw parseError(
      `Delegation Link must contain ${elementCount} or ${elementCount + 1} elements.`
    )
  }
  const grant: Delegation = {
    issuer:
      parent === undefined ? decoder.readString("issuer") : parent.delegateId,
    delegate: decoder.readString("delegate", MAX_DELEGATION_JWK_BYTES),
    audiencePermissions: decoder.readAudiencePermissions(),
    id: bytesToHex(decoder.readBytes("id", 32)) as Hex,
    epoch: ethereumIssuer ? decoder.readUint("epoch") : parent.grant.epoch,
    validAfter: decoder.readUint("validAfter"),
    validUntil: decoder.readUint("validUntil"),
    maxRequestValiditySeconds: decoder.readUint(
      "maxRequestValiditySeconds",
      UINT32_MAX
    ),
    remainingDelegations: decoder.readUint("remainingDelegations", UINT32_MAX),
    delegateProfile: decoder.readString("delegateProfile"),
    requireNonReplayable: decoder.readBoolean("requireNonReplayable"),
    requiredComponents: decoder.readStringArray("requiredComponents"),
    parentGrantHash:
      parent === undefined
        ? ZERO_DELEGATION_PARENT
        : (bytesToHex(decoder.readBytes("parentGrantHash", 32)) as Hex)
  }
  const signingChainId =
    length > elementCount ? decoder.readUint("signingChainId") : undefined
  if (signingChainId === 0) {
    throw parseError("signingChainId must be a positive integer.")
  }
  const signatureBytes = decoder.readBytes("signature")
  if (signatureBytes.length === 0) {
    throw parseError("Delegation proof is empty.")
  }
  if (decoder.offset !== bytes.length) {
    throw parseError("Delegation Link contains trailing bytes.")
  }
  return {
    grant,
    ...(signingChainId === undefined ? {} : { signingChainId }),
    signature: bytesToHex(signatureBytes) as Hex
  }
}

function parseError(message: string): Erc8128Error {
  return new Erc8128Error("PARSE_ERROR", message)
}

function tooLarge(message: string): Erc8128Error {
  return new Erc8128Error("DELEGATION_TOO_LARGE", message)
}

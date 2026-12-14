//////////////////////////////
// keyid
//////////////////////////////

import type { Address } from "../types"
import { Erc8128Error } from "./Erc8128Error"
import { isValidNonce } from "./nonce"

/** Format a positive chain ID and a 20-byte address as a lowercase ERC-8128 key ID. */
export function formatKeyId(chainId: number, address: Address): string {
  if (!Number.isSafeInteger(chainId) || chainId <= 0)
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "chainId must be positive integer."
    )
  if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
    throw new Erc8128Error("INVALID_OPTIONS", "address must be 20-byte hex.")
  }
  return `eip155:${chainId}:${address.toLowerCase()}`
}

/** Read a canonical ERC-8128 key ID. Return null for an invalid chain ID or address. */
export function parseKeyId(
  keyid: string
): { chainId: number; address: Address } | null {
  const m = /^eip155:([1-9]\d*):(0x[a-f0-9]{40})$/.exec(keyid)
  if (!m) return null
  const chainId = Number(m[1])
  if (!Number.isSafeInteger(chainId) || chainId <= 0) return null
  return { chainId, address: m[2].toLowerCase() as Address }
}

export function keyIdEquals(left: string, right: string): boolean {
  const parsedLeft = parseKeyId(left)
  const parsedRight = parseKeyId(right)
  return (
    parsedLeft !== null &&
    parsedRight !== null &&
    parsedLeft.chainId === parsedRight.chainId &&
    parsedLeft.address.toLowerCase() === parsedRight.address.toLowerCase()
  )
}

export function formatReplayKey(keyid: string, nonce: string): string {
  const parsed = parseKeyId(keyid)
  if (parsed === null && !isJwkThumbprintId(keyid)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Replay key requires a canonical Account ID or JWK Thumbprint URI."
    )
  }
  if (!isValidNonce(nonce)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Nonce must be 0-128 printable ASCII bytes."
    )
  }
  return `${keyid}:${nonce}`
}

export function isJwkThumbprintId(value: string): boolean {
  // A SHA-256 thumbprint has 43 unpadded base64url characters and two zero pad bits.
  return /^urn:ietf:params:oauth:jwk-thumbprint:sha-256:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(
    value
  )
}

import type { Address, Eip155SignatureKey } from "../types"
import { Erc8128Error } from "./Erc8128Error"
import {
  parseSfDictionary,
  serializeSfDictionary,
  sfToken
} from "./engine/structuredFields"
import { formatKeyId, parseKeyId } from "./keyId"

export const EIP155_SIGNATURE_KEY_SCHEME = "eip155"
export const SIGNATURE_KEY_FIELD_NAME = "signature-key"
export const ACCEPT_SIGNATURE_SCHEME_FIELD_NAME = "accept-signature-scheme"

export function formatAcceptSignatureScheme(): string {
  return EIP155_SIGNATURE_KEY_SCHEME
}

export function acceptsEip155SignatureScheme(value: string): boolean {
  return value
    .split(",")
    .map((scheme) => scheme.trim().toLowerCase())
    .includes(EIP155_SIGNATURE_KEY_SCHEME)
}

export function formatEip155SignatureKey(
  chainId: number,
  address: Address,
  label = "sig"
): string {
  const id = formatKeyId(chainId, address)
  try {
    return serializeSfDictionary({
      [label]: {
        value: sfToken(EIP155_SIGNATURE_KEY_SCHEME),
        params: { id }
      }
    })
  } catch {
    throw new Erc8128Error("INVALID_OPTIONS", "Signature-Key label is invalid.")
  }
}

export function parseEip155SignatureKey(
  value: string,
  label = "sig"
): Eip155SignatureKey | null {
  try {
    const dictionary = parseSfDictionary(value)
    const member = dictionary[label]
    if (
      member === undefined ||
      !("value" in member) ||
      typeof member.value !== "object" ||
      member.value.type !== "token" ||
      member.value.value !== EIP155_SIGNATURE_KEY_SCHEME ||
      Object.keys(member.params ?? {}).join(",") !== "id" ||
      typeof member.params?.id !== "string"
    ) {
      return null
    }
    const account = parseKeyId(member.params.id)
    if (account === null) return null
    return {
      ...account,
      id: formatKeyId(account.chainId, account.address),
      label,
      scheme: EIP155_SIGNATURE_KEY_SCHEME
    }
  } catch {
    return null
  }
}

export function hasSignatureKeyMember(value: string, label: string): boolean {
  try {
    return parseSfDictionary(value)[label] !== undefined
  } catch {
    return false
  }
}

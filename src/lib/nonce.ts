//////////////////////////////
// Nonce
//////////////////////////////

import type { SignOptions } from "../types"
import { Erc8128Error } from "./Erc8128Error"
import { base64UrlEncode, randomBytes } from "./utilities"

export function isValidNonce(nonce: string): boolean {
  return /^[\x20-\x7e]{0,128}$/.test(nonce)
}

export async function resolveNonce(
  opts: Pick<SignOptions, "nonce">
): Promise<string> {
  const nonce =
    typeof opts.nonce === "string"
      ? opts.nonce
      : typeof opts.nonce === "function"
        ? await opts.nonce()
        : base64UrlEncode(randomBytes(16))

  if (!isValidNonce(nonce)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Nonce must be an ASCII String no more than 128 bytes."
    )
  }
  return nonce
}

import type { ContentAddressedPermission } from "../types"
import { base64UrlEncode, sha256 } from "./utilities"

const contentAddressedPermissionPattern = /^s256:([A-Za-z0-9_-]{43})$/

export function parseContentAddressedPermission(
  value: string
): ContentAddressedPermission | null {
  const match = contentAddressedPermissionPattern.exec(value)
  if (match?.[1] === undefined) return null
  return { algorithm: "s256", digest: match[1], value }
}

export async function createContentAddressedPermission(
  definition: Uint8Array
): Promise<string> {
  return `s256:${base64UrlEncode(await sha256(definition))}`
}

export async function verifyContentAddressedPermission(
  permission: string,
  definition: Uint8Array
): Promise<boolean> {
  const parsed = parseContentAddressedPermission(permission)
  return (
    parsed !== null &&
    parsed.value === (await createContentAddressedPermission(definition))
  )
}

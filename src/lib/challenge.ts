import type {
  EthHttpSigChallenge,
  VerifyFailReason,
  VerifyPolicy
} from "../types"
import { DEFAULT_MAX_DELEGATION_CHAIN_DEPTH } from "./delegation/delegationChain"
import { isVerifyFailReason } from "./verifyFailure"

const permissionPattern = /^[\x21-\x7e]{1,256}$/

const quote = (value: string) =>
  `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`

const positiveInteger = (value: number, label: string) => {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${label} must be a positive integer.`)
  }
  return value
}

const normalizePermissions = (permissions: readonly string[]) => {
  if (
    permissions.length === 0 ||
    permissions.length > 32 ||
    permissions.some(
      (permission) =>
        !permissionPattern.test(permission) || permission.includes(" ")
    )
  ) {
    throw new Error("Challenge permissions are invalid.")
  }
  return Array.from(new Set(permissions)).sort()
}

const normalizeAudience = (audience: string) => {
  const url = new URL(audience)
  if (
    url.origin !== audience ||
    (url.protocol !== "https:" &&
      !(
        url.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)
      ))
  ) {
    throw new Error("Challenge audience must be a secure origin.")
  }
  return url.origin
}

export function formatEthHttpSigChallengeValue(
  challenge: EthHttpSigChallenge
): string {
  const parameters = [`error=${quote(challenge.error)}`]
  if (challenge.permissions !== undefined) {
    parameters.push(
      `permissions=${quote(normalizePermissions(challenge.permissions).join(" "))}`
    )
  }
  if (challenge.audience !== undefined) {
    parameters.push(`audience=${quote(normalizeAudience(challenge.audience))}`)
  }
  if (challenge.maxValiditySeconds !== undefined) {
    parameters.push(
      `max_validity=${quote(String(positiveInteger(challenge.maxValiditySeconds, "maxValiditySeconds")))}`
    )
  }
  if (challenge.maxDepth !== undefined) {
    parameters.push(
      `max_depth=${quote(String(positiveInteger(challenge.maxDepth, "maxDepth")))}`
    )
  }
  if (challenge.supportedChains !== undefined) {
    const chains = Array.from(new Set(challenge.supportedChains))
      .map((chainId) => positiveInteger(chainId, "supportedChains entry"))
      .sort((left, right) => left - right)
      .map((chainId) => `eip155:${chainId}`)
    if (chains.length === 0 || chains.length > 32) {
      throw new Error("Challenge supported chains are invalid.")
    }
    parameters.push(`chains=${quote(chains.join(" "))}`)
  }
  if (challenge.accountVerification !== undefined) {
    parameters.push(`account=${quote(challenge.accountVerification)}`)
  }
  return `eth-http-sig ${parameters.join(", ")}`
}

export function formatEthHttpSigChallenge(
  reason: VerifyFailReason,
  parameters?: Omit<EthHttpSigChallenge, "error">
): string {
  return formatEthHttpSigChallengeValue({ error: reason, ...parameters })
}

export function formatEthHttpSigChallengeForPolicy(
  reason: VerifyFailReason,
  policy: VerifyPolicy
): string {
  return formatEthHttpSigChallenge(reason, {
    ...(policy.authority === undefined
      ? {}
      : {
          audience: policy.authority.audience,
          permissions: [...policy.authority.permissions]
        }),
    ...(policy.maxValiditySec === undefined
      ? {}
      : { maxValiditySeconds: policy.maxValiditySec }),
    ...(policy.principal === "direct"
      ? {}
      : {
          maxDepth:
            policy.delegation?.maxChainDepth ??
            policy.authority?.maxDepth ??
            DEFAULT_MAX_DELEGATION_CHAIN_DEPTH
        }),
    ...(policy.supportedChains === undefined
      ? {}
      : { supportedChains: [...policy.supportedChains] }),
    ...(policy.accountVerification === undefined
      ? {}
      : { accountVerification: policy.accountVerification })
  })
}

export function parseEthHttpSigChallenge(
  value: string
): EthHttpSigChallenge | null {
  if (!value.startsWith("eth-http-sig ") || value.length > 8_192) return null
  const parameters = parseAuthParameters(value.slice("eth-http-sig ".length))
  if (parameters === null) return null
  const error = parameters.get("error")
  if (error === undefined || !isVerifyFailReason(error)) return null
  const supportedChains = parameters
    .get("chains")
    ?.split(" ")
    .map((entry) => {
      const match = /^eip155:([1-9]\d*)$/.exec(entry)
      const parsed = Number(match?.[1])
      return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : 0
    })
  const maxValiditySeconds = parseOptionalPositiveInteger(
    parameters.get("max_validity")
  )
  const maxDepth = parseOptionalPositiveInteger(parameters.get("max_depth"))
  const account = parameters.get("account")
  if (
    (parameters.has("max_validity") && maxValiditySeconds === undefined) ||
    (parameters.has("max_depth") && maxDepth === undefined)
  ) {
    return null
  }
  try {
    return {
      error,
      ...(parameters.has("permissions")
        ? {
            permissions: normalizePermissions(
              parameters.get("permissions")?.split(" ") ?? []
            )
          }
        : {}),
      ...(parameters.has("audience")
        ? { audience: normalizeAudience(parameters.get("audience") ?? "") }
        : {}),
      ...(maxValiditySeconds === undefined ? {} : { maxValiditySeconds }),
      ...(maxDepth === undefined ? {} : { maxDepth }),
      ...(supportedChains === undefined
        ? {}
        : {
            supportedChains: supportedChains.map((chainId) =>
              positiveInteger(chainId, "supported chain")
            )
          }),
      ...(account === undefined
        ? {}
        : account === "eoa-only" || account === "universal"
          ? { accountVerification: account }
          : (() => {
              throw new Error("Invalid account posture.")
            })())
    }
  } catch {
    return null
  }
}

function parseOptionalPositiveInteger(value: string | undefined) {
  if (value === undefined) return undefined
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined
}

function parseAuthParameters(value: string): Map<string, string> | null {
  const parameters = new Map<string, string>()
  let index = 0
  while (index < value.length) {
    while (value[index] === " ") index += 1
    const keyMatch = /^[a-z_]+/.exec(value.slice(index))
    if (keyMatch === null) return null
    const key = keyMatch[0]
    index += key.length
    if (value[index] !== "=" || value[index + 1] !== '"') return null
    index += 2
    let parsed = ""
    let closed = false
    while (index < value.length) {
      const character = value[index]
      index += 1
      if (character === '"') {
        closed = true
        break
      }
      if (character === "\\") {
        const escaped = value[index]
        if (escaped !== "\\" && escaped !== '"') return null
        parsed += escaped
        index += 1
      } else {
        parsed += character
      }
    }
    if (!closed || parameters.has(key)) return null
    parameters.set(key, parsed)
    while (value[index] === " ") index += 1
    if (index < value.length) {
      if (value[index] !== ",") return null
      index += 1
      if (index === value.length) return null
    }
  }
  return parameters
}

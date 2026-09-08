import type { Erc8128Challenge, VerifyFailReason, VerifyPolicy } from "../types"
import { effectiveDelegationChainDepth } from "./delegation/delegationChain"
import { MAX_DELEGATION_PERMISSION_ENTRIES } from "./delegation/limits"
import { isVerifyFailReason } from "./verifyFailure"

const sfTokenPattern = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]{0,255}$/
const maximumInteger = 9_007_199_254_740_991
const authorityParameterNames = new Set([
  "audience",
  "max_depth",
  "max_validity",
  "permissions"
])

const quote = (value: string) =>
  `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`

const positiveInteger = (value: number, label: string) => {
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximumInteger) {
    throw new Error(`${label} must be a positive integer.`)
  }
  return value
}

const normalizePermissions = (permissions: readonly string[]) => {
  if (
    permissions.length === 0 ||
    permissions.length > MAX_DELEGATION_PERMISSION_ENTRIES ||
    permissions.some((permission) => !sfTokenPattern.test(permission)) ||
    new Set(permissions).size !== permissions.length
  ) {
    throw new Error("Challenge permissions are invalid.")
  }
  return [...permissions]
}

const normalizeAudience = (audience: string) => {
  const url = new URL(audience)
  if (
    url.protocol !== "https:" ||
    url.origin !== audience ||
    url.username !== "" ||
    url.password !== "" ||
    url.hostname.endsWith(".")
  ) {
    throw new Error("Challenge audience must be a canonical HTTPS origin.")
  }
  return audience
}

export function formatErc8128ChallengeValue(
  challenge: Erc8128Challenge
): string {
  const parameters: string[] = []
  if (challenge.error !== undefined) {
    parameters.push(`error=${quote(challenge.error)}`)
  }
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
    const chains = challenge.supportedChains.map((chainId) =>
      positiveInteger(chainId, "supportedChains entry")
    )
    if (
      chains.length === 0 ||
      chains.length > 32 ||
      new Set(chains).size !== chains.length
    ) {
      throw new Error("Challenge supported chains are invalid.")
    }
    parameters.push(
      `chains=${quote(chains.map((chainId) => `eip155:${chainId}`).join(" "))}`
    )
  }
  if (challenge.accountVerification !== undefined) {
    parameters.push(`account=${quote(challenge.accountVerification)}`)
  }
  return parameters.length === 0
    ? "ERC8128"
    : `ERC8128 ${parameters.join(", ")}`
}

export function formatErc8128Challenge(
  reason: VerifyFailReason,
  parameters?: Omit<Erc8128Challenge, "error">
): string {
  return formatErc8128ChallengeValue({ error: reason, ...parameters })
}

export function formatErc8128ChallengeForPolicy(
  reason: VerifyFailReason,
  policy: VerifyPolicy
): string {
  return formatErc8128Challenge(reason, {
    ...(policy.authority === undefined
      ? {}
      : {
          ...(policy.authority.audience === undefined
            ? {}
            : { audience: policy.authority.audience }),
          ...(policy.authority.permissions === undefined
            ? {}
            : { permissions: [...policy.authority.permissions] }),
          ...(policy.authority.maxGrantValiditySec === undefined
            ? {}
            : {
                maxValiditySeconds: policy.authority.maxGrantValiditySec
              })
        }),
    ...(policy.principal === "direct" ||
    (policy.delegation === undefined &&
      policy.authority === undefined &&
      policy.maxDelegationDepth === undefined)
      ? {}
      : {
          maxDepth: effectiveDelegationChainDepth(
            policy.delegation?.maxChainDepth,
            policy.authority?.maxDepth,
            policy.maxDelegationDepth
          )
        }),
    ...(policy.supportedChains === undefined
      ? {}
      : { supportedChains: [...policy.supportedChains] }),
    ...(policy.accountVerification === undefined
      ? {}
      : { accountVerification: policy.accountVerification })
  })
}

export function parseErc8128Challenge(value: string): Erc8128Challenge | null {
  if (value.length > 8_192) return null
  const match = /^ERC8128(?:\s+(.*))?$/i.exec(value)
  if (match === null) return null
  const parsed = parseAuthParameters(match[1] ?? "")
  if (parsed === null) return null
  const { parameters, repeated } = parsed
  const errorValue = parameters.get("error")
  if (
    repeated.has("error") ||
    (errorValue !== undefined && !isVerifyFailReason(errorValue))
  ) {
    return null
  }
  const challenge: Erc8128Challenge = {
    ...(errorValue === undefined ? {} : { error: errorValue })
  }
  const chainsValue = parameters.get("chains")
  if (repeated.has("chains")) return null
  if (chainsValue !== undefined) {
    const supportedChains = parseChains(chainsValue)
    if (supportedChains === null) return null
    challenge.supportedChains = supportedChains
  }
  const account = parameters.get("account")
  if (repeated.has("account")) return null
  if (account !== undefined) {
    if (account !== "eoa-only" && account !== "universal") return null
    challenge.accountVerification = account
  }

  const authorityInvalid = [...authorityParameterNames].some((name) =>
    repeated.has(name)
  )
  if (authorityInvalid) return challenge
  try {
    const permissions = parameters.get("permissions")
    const audience = parameters.get("audience")
    const maxValiditySeconds = parseOptionalPositiveInteger(
      parameters.get("max_validity")
    )
    const maxDepth = parseOptionalPositiveInteger(parameters.get("max_depth"))
    if (
      (parameters.has("max_validity") && maxValiditySeconds === undefined) ||
      (parameters.has("max_depth") && maxDepth === undefined)
    ) {
      return challenge
    }
    return {
      ...challenge,
      ...(permissions === undefined
        ? {}
        : { permissions: normalizePermissions(permissions.split(" ")) }),
      ...(audience === undefined
        ? {}
        : { audience: normalizeAudience(audience) }),
      ...(maxValiditySeconds === undefined ? {} : { maxValiditySeconds }),
      ...(maxDepth === undefined ? {} : { maxDepth })
    }
  } catch {
    return challenge
  }
}

function parseChains(value: string): number[] | null {
  const entries = value.split(" ")
  if (
    entries.length === 0 ||
    entries.length > 32 ||
    entries.some((entry) => entry.length === 0)
  ) {
    return null
  }
  const chains: number[] = []
  for (const entry of entries) {
    const match = /^eip155:([1-9]\d*)$/.exec(entry)
    const chainId = Number(match?.[1])
    if (!Number.isSafeInteger(chainId) || chainId <= 0) return null
    chains.push(chainId)
  }
  return new Set(chains).size === chains.length ? chains : null
}

function parseOptionalPositiveInteger(value: string | undefined) {
  if (value === undefined) return undefined
  if (!/^[1-9]\d*$/.test(value)) return undefined
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed <= maximumInteger
    ? parsed
    : undefined
}

function parseAuthParameters(value: string): {
  parameters: Map<string, string>
  repeated: Set<string>
} | null {
  const parameters = new Map<string, string>()
  const repeated = new Set<string>()
  let index = 0
  while (index < value.length) {
    while (value[index] === " ") index += 1
    const keyMatch = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+/.exec(value.slice(index))
    if (keyMatch === null) return null
    const rawKey = keyMatch[0]
    const key = rawKey.toLowerCase()
    index += rawKey.length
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
    if (!closed) return null
    if (parameters.has(key)) repeated.add(key)
    parameters.set(key, parsed)
    while (value[index] === " ") index += 1
    if (index < value.length) {
      if (value[index] !== ",") return null
      index += 1
      if (index === value.length) return null
    }
  }
  return { parameters, repeated }
}

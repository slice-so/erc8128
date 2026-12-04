import type { Erc8128Challenge, VerifyFailReason, VerifyPolicy } from "../types"
import { effectiveDelegationChainDepth } from "./delegation/delegationChain"
import { normalizeAudienceOrigin } from "./delegation/delegationField"
import { MAX_AUTHORITY_SCOPES } from "./delegation/limits"
import { isVerifyFailReason } from "./verifyFailure"

const sfTokenPattern = /^[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]{0,255}$/
const httpTokenPattern = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+/
const maximumInteger = 9_007_199_254_740_991
const authorityParameterNames = [
  "audience",
  "max_depth",
  "max_grant_validity_sec",
  "scope"
] as const

type AuthorityMetadata = Pick<
  Erc8128Challenge,
  "audience" | "maxDepth" | "maxGrantValiditySeconds" | "scopes"
>

const quote = (value: string) =>
  `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`

const positiveInteger = (value: number, label: string) => {
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximumInteger) {
    throw new Error(`${label} must be a positive integer.`)
  }
  return value
}

/** 1 to 32 distinct RFC 9651 Tokens, each at most 256 bytes. */
const normalizeScopes = (scopes: readonly string[]) => {
  if (
    scopes.length === 0 ||
    scopes.length > MAX_AUTHORITY_SCOPES ||
    scopes.some((scope) => !sfTokenPattern.test(scope)) ||
    new Set(scopes).size !== scopes.length
  ) {
    throw new Error("Challenge scopes are invalid.")
  }
  return [...scopes]
}

/** The same canonical-origin rule as a grant Audience, HTTPS only. */
const normalizeAudience = (audience: string) => {
  try {
    return normalizeAudienceOrigin(audience)
  } catch {
    throw new Error("Challenge audience must be a canonical HTTPS origin.")
  }
}

export function formatErc8128ChallengeValue(
  challenge: Erc8128Challenge
): string {
  const parameters: string[] = []
  if (challenge.error !== undefined) {
    parameters.push(`error=${quote(challenge.error)}`)
  }
  if (challenge.scopes !== undefined) {
    parameters.push(
      `scope=${quote(normalizeScopes(challenge.scopes).join(" "))}`
    )
  }
  if (challenge.audience !== undefined) {
    parameters.push(`audience=${quote(normalizeAudience(challenge.audience))}`)
  }
  if (challenge.maxGrantValiditySeconds !== undefined) {
    parameters.push(
      `max_grant_validity_sec=${quote(String(positiveInteger(challenge.maxGrantValiditySeconds, "maxGrantValiditySeconds")))}`
    )
  }
  if (challenge.maxDepth !== undefined) {
    parameters.push(
      `max_depth=${quote(String(positiveInteger(challenge.maxDepth, "maxDepth")))}`
    )
  }
  if (challenge.maxValiditySeconds !== undefined) {
    parameters.push(
      `max_validity_sec=${quote(String(positiveInteger(challenge.maxValiditySeconds, "maxValiditySeconds")))}`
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

/**
 * The challenge for a failure under `policy`. `failure` is the verification
 * result: its `maxValiditySec` becomes `max_validity_sec` for
 * `request_validity_too_long`.
 */
export function formatErc8128ChallengeForPolicy(
  reason: VerifyFailReason,
  policy: VerifyPolicy,
  failure?: { maxValiditySec?: number }
): string {
  return formatErc8128Challenge(reason, {
    ...(reason === "request_validity_too_long" &&
    failure?.maxValiditySec !== undefined
      ? { maxValiditySeconds: failure.maxValiditySec }
      : {}),
    ...(policy.authority === undefined
      ? {}
      : {
          ...(policy.authority.audience === undefined
            ? {}
            : { audience: policy.authority.audience }),
          ...(policy.authority.scopes === undefined
            ? {}
            : { scopes: [...policy.authority.scopes] }),
          ...(policy.authority.maxGrantValiditySec === undefined
            ? {}
            : {
                maxGrantValiditySeconds: policy.authority.maxGrantValiditySec
              })
        }),
    ...(policy.disableDelegatedSignatures === true ||
    (policy.delegation === undefined &&
      policy.authority === undefined &&
      policy.maxDelegationDepth === undefined)
      ? {}
      : {
          maxDepth: effectiveDelegationChainDepth(
            policy.delegation?.maxChainDepth,
            policy.maxDelegationDepth
          )
        }),
    ...(policy.supportedChains === undefined
      ? {}
      : { supportedChains: [...policy.supportedChains] })
  })
}

/**
 * Parse the `ERC8128` challenge of a `WWW-Authenticate` value, which may list
 * other challenges before or after it. Invalid ERC-8128 parameters (`error`,
 * `chains`, `max_validity_sec`) reject the challenge; invalid or repeated ERC-8395 authority
 * parameters drop only the authority metadata; unknown parameters are ignored.
 */
export function parseErc8128Challenge(value: string): Erc8128Challenge | null {
  if (value.length > 8_192) return null
  const start = findErc8128Challenge(value)
  if (start === -1) return null
  const { parameters, repeated } = parseAuthParameters(
    value[start] === "," ? "" : value.slice(start)
  )
  const errorValue = parameters.get("error")
  if (
    repeated.has("error") ||
    errorValue === null ||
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
    const supportedChains =
      chainsValue === null ? null : parseChains(chainsValue)
    if (supportedChains === null) return null
    challenge.supportedChains = supportedChains
  }
  const maxValidityValue = parameters.get("max_validity_sec")
  if (repeated.has("max_validity_sec")) return null
  if (maxValidityValue !== undefined) {
    const maxValiditySeconds = parseOptionalPositiveInteger(maxValidityValue)
    if (maxValiditySeconds === undefined) return null
    challenge.maxValiditySeconds = maxValiditySeconds
  }
  const authority = parseAuthority(parameters, repeated)
  return authority === null ? challenge : { ...challenge, ...authority }
}

/**
 * The offset just past the first `ERC8128` auth-scheme, or -1. The scheme
 * starts the value or follows a comma outside quoted-strings, and ends at
 * whitespace, a comma or the end, so an `erc8128=` auth-param is no match.
 */
export function findErc8128Challenge(value: string): number {
  let quoted = false
  let listStart = true
  for (let index = 0; index < value.length; index += 1) {
    const character = value[index]
    if (quoted) {
      if (character === "\\") index += 1
      else if (character === '"') quoted = false
      continue
    }
    if (character === ",") {
      listStart = true
      continue
    }
    if (character === " " || character === "\t") continue
    if (
      listStart &&
      value.slice(index, index + 7).toLowerCase() === "erc8128" &&
      [undefined, " ", "\t", ","].includes(value[index + 7])
    ) {
      return index + 7
    }
    if (character === '"') quoted = true
    listStart = false
  }
  return -1
}

/** All ERC-8395 authority metadata, or null when any of it is repeated or invalid. */
function parseAuthority(
  parameters: Map<string, string | null>,
  repeated: Set<string>
): AuthorityMetadata | null {
  if (
    authorityParameterNames.some(
      (name) => repeated.has(name) || parameters.get(name) === null
    )
  ) {
    return null
  }
  const scopes = parameters.get("scope")
  const audience = parameters.get("audience")
  const maxGrantValidity = parameters.get("max_grant_validity_sec")
  const maxDepth = parameters.get("max_depth")
  const maxGrantValiditySeconds = parseOptionalPositiveInteger(maxGrantValidity)
  const maxDepthValue = parseOptionalPositiveInteger(maxDepth)
  if (
    (maxGrantValidity !== undefined && maxGrantValiditySeconds === undefined) ||
    (maxDepth !== undefined && maxDepthValue === undefined)
  ) {
    return null
  }
  try {
    return {
      ...(scopes === undefined || scopes === null
        ? {}
        : { scopes: normalizeScopes(scopes.split(" ")) }),
      ...(audience === undefined || audience === null
        ? {}
        : { audience: normalizeAudience(audience) }),
      ...(maxGrantValiditySeconds === undefined
        ? {}
        : { maxGrantValiditySeconds }),
      ...(maxDepthValue === undefined ? {} : { maxDepth: maxDepthValue })
    }
  } catch {
    return null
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

function parseOptionalPositiveInteger(value: string | null | undefined) {
  if (value === undefined || value === null) return undefined
  if (!/^[1-9]\d*$/.test(value)) return undefined
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed <= maximumInteger
    ? parsed
    : undefined
}

/**
 * RFC 9110 auth-params by lowercase name. A value is null unless it is a
 * well-formed quoted-string, which every ERC-8128 and ERC-8395 parameter
 * requires; a malformed parameter is skipped up to the next comma. A token
 * without "=" begins another challenge and ends this one.
 */
function parseAuthParameters(value: string): {
  parameters: Map<string, string | null>
  repeated: Set<string>
} {
  const parameters = new Map<string, string | null>()
  const repeated = new Set<string>()
  let index = 0
  const skipWhitespace = () => {
    while (value[index] === " " || value[index] === "\t") index += 1
  }
  while (index < value.length) {
    skipWhitespace()
    if (index >= value.length) break
    if (value[index] === ",") {
      index += 1
      continue
    }
    const key = httpTokenPattern.exec(value.slice(index))?.[0]
    if (key === undefined) {
      index = nextListElement(value, index)
      continue
    }
    index += key.length
    skipWhitespace()
    if (value[index] !== "=") break
    index += 1
    skipWhitespace()
    let parsed: string | null = null
    if (value[index] === '"') {
      const quoted = readQuotedString(value, index)
      parsed = quoted.value
      index = quoted.end
    } else {
      index += httpTokenPattern.exec(value.slice(index))?.[0].length ?? 0
    }
    skipWhitespace()
    if (index < value.length && value[index] !== ",") {
      parsed = null
      index = nextListElement(value, index)
    }
    const name = key.toLowerCase()
    if (parameters.has(name)) repeated.add(name)
    parameters.set(name, parsed)
  }
  return { parameters, repeated }
}

/** A quoted-string at `start`; null for an unterminated one or another escape than \\ or \". */
function readQuotedString(
  value: string,
  start: number
): { value: string | null; end: number } {
  let parsed = ""
  let valid = true
  let index = start + 1
  while (index < value.length) {
    const character = value[index]
    index += 1
    if (character === '"') return { value: valid ? parsed : null, end: index }
    if (character === "\\") {
      const escaped = value[index]
      if (escaped === "\\" || escaped === '"') parsed += escaped
      else valid = false
      index += 1
    } else {
      parsed += character
    }
  }
  return { value: null, end: value.length }
}

/** The index of the next comma outside a quoted-string, or the end. */
function nextListElement(value: string, start: number): number {
  let quoted = false
  for (let index = start; index < value.length; index += 1) {
    const character = value[index]
    if (quoted) {
      if (character === "\\") index += 1
      else if (character === '"') quoted = false
    } else if (character === '"') {
      quoted = true
    } else if (character === ",") {
      return index
    }
  }
  return value.length
}

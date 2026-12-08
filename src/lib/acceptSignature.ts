import type {
  AcceptSignatureRequestShape,
  AcceptSignatureSignOptions,
  ComponentIdentifier,
  CoveredComponent,
  ParsedAcceptSignatureMember,
  RegisteredDelegateSigner,
  SelectAcceptSignatureRetryOptionsArgs,
  SfBareItem
} from "../types"
import { isEthereumDelegateProfile } from "./delegation/delegateProfile"
import {
  DELEGATION_COMPONENT,
  TAG_DELEGATED,
  TAG_REQUEST
} from "./delegation/delegationField"
import { isMlDsaDelegateProfile } from "./delegation/mlDsa"
import { Erc8128Error } from "./Erc8128Error"
import {
  componentIdentifierEquals,
  normalizeComponentIdentifiers,
  serializeComponentIdentifier
} from "./engine/componentIdentifier"
import {
  assertLabel,
  parseInnerListWithBareParams,
  splitTopLevelCommas
} from "./engine/createSignatureInput"
import { serializeSfMember, sfToken } from "./engine/structuredFields"
import { requiredRequestBoundComponents } from "./policies/isRequestBound"
import { sanitizeUrl } from "./utilities"

const profileTags = [TAG_REQUEST, TAG_DELEGATED] as const
const supportedBareParams = new Set(["created", "expires", "keyid", "nonce"])
const supportedParams = new Set([...supportedBareParams, "tag", "alg"])
const requestBoundComponents = requiredRequestBoundComponents({
  hasBody: false,
  hasQuery: false
})

const serializeAcceptSignatureValue = (
  components: CoveredComponent[],
  tag: (typeof profileTags)[number],
  requireNonce: boolean,
  alg?: string
) => {
  const items = components
    .map((component) =>
      serializeComponentIdentifier(
        typeof component === "string" ? { name: component } : component
      )
    )
    .join(" ")
  return `(${items});keyid;created;expires;tag="${tag}"${
    requireNonce ? ";nonce" : ""
  }${alg === undefined ? "" : `;alg=${serializeSfMember({ value: alg })}`}`
}

export function buildAcceptSignatureHeader(args: {
  requestBoundRequired: CoveredComponent[]
  allowReplayable: boolean
  includeDelegated?: boolean
  registeredDelegateProfiles?: readonly RegisteredDelegateSigner["delegateProfile"][]
}): string {
  const entries: string[] = []
  const seen = new Set<string>()
  let index = 1
  const add = (
    components: CoveredComponent[],
    tag: (typeof profileTags)[number],
    requireNonce: boolean,
    alg?: string
  ) => {
    const value = serializeAcceptSignatureValue(
      components,
      tag,
      requireNonce,
      alg
    )
    if (seen.has(value)) return
    seen.add(value)
    entries.push(`sig${index}=${value}`)
    index += 1
  }

  add(args.requestBoundRequired, TAG_REQUEST, !args.allowReplayable)
  if (args.includeDelegated) {
    // A policy may already require the field when present.
    const delegatedComponents = args.requestBoundRequired.some((component) =>
      componentIdentifierEquals(component, DELEGATION_COMPONENT)
    )
      ? args.requestBoundRequired
      : [...args.requestBoundRequired, DELEGATION_COMPONENT]
    add(delegatedComponents, TAG_DELEGATED, !args.allowReplayable)
    // A JWS algorithm (ML-DSA) can't be named in `alg`: the member above
    // without one covers it.
    for (const alg of args.registeredDelegateProfiles ?? []) {
      if (!isMlDsaDelegateProfile(alg))
        add(delegatedComponents, TAG_DELEGATED, !args.allowReplayable, alg)
    }
  }
  return entries.join(", ")
}

const readTag = (value: SfBareItem | true | undefined) =>
  typeof value === "string" &&
  profileTags.includes(value as (typeof profileTags)[number])
    ? (value as (typeof profileTags)[number])
    : null

const readNonce = (value: SfBareItem | true | undefined) => {
  if (value === undefined || value === true) return value
  return typeof value === "string" && /^[\x20-\x7e]{0,128}$/.test(value)
    ? value
    : null
}

export function parseAcceptSignatureHeader(
  headerValue: string,
  requestShape?: AcceptSignatureRequestShape,
  minimumOptions?: Partial<AcceptSignatureSignOptions>,
  delegateProfile?: string
): ParsedAcceptSignatureMember[] {
  const output: ParsedAcceptSignatureMember[] = []
  for (const raw of splitTopLevelCommas(headerValue)) {
    const member = raw.trim()
    if (member === "") continue
    const separator = member.indexOf("=")
    if (separator <= 0) {
      throw parseError("Accept-Signature member is missing '='.")
    }
    const label = member.slice(0, separator).trim()
    assertLabel(label)
    const acceptSignatureValue = member.slice(separator + 1).trim()
    const parsed = parseInnerListWithBareParams(acceptSignatureValue)
    if (
      Object.keys(parsed.params).some((param) => !supportedParams.has(param))
    ) {
      throw parseError("Accept-Signature requests an unsupported parameter.")
    }
    if (parsed.params.created !== true || parsed.params.expires !== true) {
      throw parseError("Accept-Signature must request created and expires.")
    }
    if (parsed.params.keyid !== undefined && parsed.params.keyid !== true) {
      throw parseError("Accept-Signature keyid must be bare when present.")
    }
    const tag = readTag(parsed.params.tag)
    const nonce = readNonce(parsed.params.nonce)
    if (tag === null || nonce === null) {
      throw parseError("Accept-Signature has an invalid tag or nonce.")
    }
    const alg = parsed.params.alg
    if (alg !== undefined) {
      if (tag !== TAG_DELEGATED || typeof alg !== "string") {
        throw parseError(
          "Accept-Signature alg must be a String on a delegated offer."
        )
      }
      sfToken(alg)
    }
    // A set, in any order (ERC-8128 §6): the retry's Signature-Input order is
    // what verification reads.
    if (
      requestBoundComponents.some(
        (component) =>
          !parsed.items.some((item) =>
            componentIdentifierEquals(component, item)
          )
      ) ||
      new Set(parsed.items.map(serializeComponentIdentifier)).size !==
        parsed.items.length
    ) {
      throw parseError(
        "Accept-Signature must contain each request-bound component exactly once."
      )
    }
    if (
      tag === TAG_DELEGATED &&
      !parsed.items.some((component) =>
        componentIdentifierEquals(component, DELEGATION_COMPONENT)
      )
    ) {
      throw parseError("A delegated offer must cover the delegation field.")
    }
    const requiredParams = Array.from(new Set(parsed.bareParams))
    const candidate = {
      components: parsed.items,
      label,
      nonce: typeof nonce === "string" ? nonce : undefined,
      requiredParams,
      tag,
      ...(typeof alg === "string" ? { alg } : {})
    }
    const signOptions =
      requestShape && matchesDelegateProfile(candidate, delegateProfile)
        ? withSafeSignOptions(
            deriveAcceptSignatureSignOptions(
              candidate,
              requestShape,
              minimumOptions?.replay
            ),
            minimumOptions
          )
        : {}
    output.push({
      acceptSignatureValue,
      components: parsed.items,
      label,
      ...(typeof nonce === "string" ? { nonce } : {}),
      requiredParams,
      tag,
      ...(typeof alg === "string" ? { alg } : {}),
      ...signOptions
    })
  }
  return output
}

export function acceptSignatureMemberToSignOptions(
  member: Pick<
    ParsedAcceptSignatureMember,
    "alg" | "components" | "label" | "nonce" | "requiredParams" | "tag"
  >,
  requestShape: AcceptSignatureRequestShape,
  minimumOptions?: Partial<AcceptSignatureSignOptions>,
  delegateProfile?: string
): AcceptSignatureSignOptions {
  if (!matchesDelegateProfile(member, delegateProfile)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Accept-Signature does not match the existing delegate profile."
    )
  }
  const candidate = deriveAcceptSignatureSignOptions(
    member,
    requestShape,
    minimumOptions?.replay
  )
  if (!meetsMinimumPosture(candidate, minimumOptions)) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Accept-Signature would weaken the client's minimum signing posture."
    )
  }
  return candidate
}

function deriveAcceptSignatureSignOptions(
  member: Pick<
    ParsedAcceptSignatureMember,
    "alg" | "components" | "label" | "nonce" | "requiredParams" | "tag"
  >,
  requestShape: AcceptSignatureRequestShape,
  preferredReplay: AcceptSignatureSignOptions["replay"] = "non-replayable"
): AcceptSignatureSignOptions {
  const required = requiredRequestBoundComponents(toRequestShape(requestShape))
  const requestBound = includesAllComponents(required, member.components)
  if (!requestBound) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Accept-Signature does not satisfy the request-bound baseline."
    )
  }
  return {
    binding: "request-bound",
    replay:
      member.requiredParams.includes("nonce") || member.nonce !== undefined
        ? "non-replayable"
        : preferredReplay,
    components: member.components,
    exactComponents: true,
    label: member.label,
    ...(member.nonce === undefined ? {} : { nonce: member.nonce })
  }
}

export function normalizeAcceptSignatureSignOptions(
  options?: Partial<AcceptSignatureSignOptions>
): AcceptSignatureSignOptions {
  const binding = options?.binding ?? "request-bound"
  const replay = options?.replay ?? "non-replayable"
  const seen = new Set<string>()
  const components: ComponentIdentifier[] = []
  for (const raw of options?.components ?? []) {
    const component = normalizeComponentIdentifiers([raw])[0]
    if (component === undefined) continue
    const key = serializeComponentIdentifier(component)
    if (seen.has(key)) continue
    seen.add(key)
    components.push(component)
  }
  return {
    binding,
    replay,
    components,
    ...(options?.exactComponents ? { exactComponents: true as const } : {}),
    ...(options?.label === undefined ? {} : { label: options.label }),
    ...(options?.nonce === undefined ? {} : { nonce: options.nonce })
  }
}

export function selectAcceptSignatureRetryOptions(
  args: SelectAcceptSignatureRetryOptionsArgs
): AcceptSignatureSignOptions | null {
  const attempted = new Set(
    (args.attemptedOptions ?? []).map((options) =>
      serializeNormalizedSignOptions(
        normalizeAcceptSignatureSignOptions(options)
      )
    )
  )
  for (const member of args.members) {
    if (args.tag !== undefined && member.tag !== args.tag) continue
    if (!matchesDelegateProfile(member, args.delegateProfile)) continue
    const candidate = deriveAcceptSignatureSignOptions(
      member,
      args.requestShape,
      args.minimumOptions?.replay
    )
    if (!meetsMinimumPosture(candidate, args.minimumOptions)) continue
    if (!attempted.has(serializeNormalizedSignOptions(candidate))) {
      return candidate
    }
  }
  return null
}

function matchesDelegateProfile(
  member: Pick<ParsedAcceptSignatureMember, "alg" | "tag">,
  profile: string | undefined
): boolean {
  if (profile === undefined || isEthereumDelegateProfile(profile)) {
    return member.alg === undefined
  }
  if (isMlDsaDelegateProfile(profile)) {
    return member.tag === TAG_DELEGATED && member.alg === undefined
  }
  return member.tag === TAG_DELEGATED && member.alg === profile
}

const withSafeSignOptions = (
  candidate: AcceptSignatureSignOptions,
  minimum: Partial<AcceptSignatureSignOptions> | undefined
): { signOptions?: AcceptSignatureSignOptions } =>
  meetsMinimumPosture(candidate, minimum) ? { signOptions: candidate } : {}

function meetsMinimumPosture(
  candidate: AcceptSignatureSignOptions,
  minimumOptions: Partial<AcceptSignatureSignOptions> | undefined
) {
  const minimum = normalizeAcceptSignatureSignOptions(minimumOptions)
  return !(
    (minimum.binding === "request-bound" &&
      candidate.binding !== "request-bound") ||
    (minimum.replay === "non-replayable" &&
      candidate.replay !== "non-replayable") ||
    !includesAllComponents(minimum.components, candidate.components)
  )
}

const toRequestShape = (requestShape: AcceptSignatureRequestShape) => {
  if (!(requestShape instanceof Request)) return requestShape
  return {
    hasQuery: sanitizeUrl(requestShape.url).search.length > 0,
    hasBody: requestShape.body !== null
  }
}

const includesAllComponents = (
  required: CoveredComponent[],
  components: CoveredComponent[]
) =>
  required.every((component) =>
    components.some((candidate) =>
      componentIdentifierEquals(candidate, component)
    )
  )

const serializeNormalizedSignOptions = (options: AcceptSignatureSignOptions) =>
  `${options.binding}\u0000${options.replay}\u0000${
    options.label ?? ""
  }\u0000${options.nonce === undefined ? "absent" : `present:${options.nonce}`}\u0000${options.components
    .map((component) =>
      serializeComponentIdentifier(
        typeof component === "string" ? { name: component } : component
      )
    )
    .join("\u0000")}`

const parseError = (message: string) => new Erc8128Error("PARSE_ERROR", message)

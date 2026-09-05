import type {
  Erc8128ProblemDetails,
  VerifyFailReason,
  VerifyResult
} from "../types"
import { Erc8128Error } from "./Erc8128Error"
import { isVerifyFailReason } from "./verifyFailure"

export {
  formatErc8128Challenge,
  formatErc8128ChallengeForPolicy,
  formatErc8128ChallengeValue
} from "./challenge"

const UNAVAILABLE_REASONS = new Set<VerifyFailReason>([
  "signature_verification_unavailable",
  "grant_verification_unavailable",
  "revocation_unavailable"
])
const BAD_REQUEST_REASONS = new Set<VerifyFailReason>([
  "request_too_large",
  "signature_input_invalid",
  "signature_too_large",
  "delegation_too_large",
  "delegation_chain_too_long"
])

const getFailureStatus = (reason: VerifyFailReason) =>
  UNAVAILABLE_REASONS.has(reason)
    ? (503 as const)
    : BAD_REQUEST_REASONS.has(reason)
      ? (400 as const)
      : reason === "insufficient_permissions"
        ? (403 as const)
        : (401 as const)

export function formatErc8128ProblemDetails(
  failure: Extract<VerifyResult, { ok: false }>
): Erc8128ProblemDetails {
  const status = getFailureStatus(failure.reason)
  return {
    type: `https://erc8128.org/problems/${failure.reason}`,
    title:
      status === 503
        ? "Authentication verification is temporarily unavailable"
        : status === 403
          ? "Authenticated authority is insufficient"
          : "Ethereum HTTP authentication failed",
    status,
    ...(failure.detail === undefined ? {} : { detail: failure.detail }),
    reason: failure.reason
  }
}

export function parseErc8128ProblemDetails(
  value: string
): Erc8128ProblemDetails {
  let parsed: Erc8128ProblemDetails
  try {
    parsed = JSON.parse(value) as Erc8128ProblemDetails
  } catch {
    throw new Erc8128Error("PARSE_ERROR", "Invalid problem details JSON.")
  }
  if (
    typeof parsed.type !== "string" ||
    typeof parsed.title !== "string" ||
    ![400, 401, 403, 503].includes(parsed.status) ||
    typeof parsed.reason !== "string" ||
    !isVerifyFailReason(parsed.reason) ||
    (parsed.detail !== undefined && typeof parsed.detail !== "string")
  ) {
    throw new Erc8128Error("PARSE_ERROR", "Invalid ERC-8128 problem details.")
  }
  if (parsed.status !== getFailureStatus(parsed.reason)) {
    throw new Erc8128Error(
      "PARSE_ERROR",
      "ERC-8128 problem status does not match its reason."
    )
  }
  return parsed
}

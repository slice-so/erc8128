import type { Delegation, DelegationTypedData } from "../../types"
import {
  DELEGATION_TYPE_STRING,
  DELEGATION_TYPES,
  validateDelegationStructure
} from "./delegationField"
import { ZERO_DELEGATION_PARENT } from "./limits"
import { DELEGATION_VERIFIER_ADDRESS } from "./verifier"

type DelegationDisplayField = {
  path:
    | keyof Delegation
    | `${"audiences" | "permissions" | "requiredComponents"}.[]`
  label: string
  format: "raw" | "date" | "duration"
  params?: { encoding: "timestamp" }
  visible?: "optional" | { readonly ifNotIn: readonly string[] }
}

// One level of standard ERC-7730 groups, shared with Slice ID.
// Optional fields are still signed and validated; only their display is optional.
// Keep this display definition aligned with registry/slice/eip712-erc8128-delegation.json
// in the ERC-7730 registry. Submission JSON and renderer fixtures live there, not here.
const groups = [
  {
    $id: "access",
    label: "Access",
    fields: [
      { path: "issuer", label: "Authorizing identity", format: "raw" },
      { path: "delegate", label: "Authorized delegate", format: "raw" },
      { path: "audiences.[]", label: "Allowed services", format: "raw" },
      { path: "permissions.[]", label: "Permissions", format: "raw" }
    ]
  },
  {
    $id: "duration",
    label: "Duration and sharing",
    fields: [
      {
        path: "validAfter",
        label: "Valid from",
        format: "date",
        params: { encoding: "timestamp" }
      },
      {
        path: "validUntil",
        label: "Expires at",
        format: "date",
        params: { encoding: "timestamp" }
      },
      {
        path: "remainingDelegations",
        label: "Re-delegation levels",
        format: "raw"
      }
    ]
  },
  {
    $id: "security",
    label: "Request security",
    fields: [
      {
        path: "maxRequestValiditySeconds",
        label: "Request lifetime",
        format: "duration"
      },
      {
        path: "requireNonReplayable",
        label: "Single-use requests",
        format: "raw"
      },
      { path: "delegateProfile", label: "Signing method", format: "raw" }
    ]
  },
  {
    // Keep a potentially empty array separate: some renderers otherwise drop
    // the entire group, including its scalar security constraints.
    $id: "components",
    label: "Signed request parts",
    fields: [
      {
        path: "requiredComponents.[]",
        label: "Signed request parts",
        format: "raw"
      }
    ]
  },
  {
    $id: "technical",
    label: "Technical details",
    fields: [
      {
        path: "id",
        label: "Authorization ID",
        format: "raw",
        visible: "optional"
      },
      {
        path: "epoch",
        label: "Revocation version",
        format: "raw",
        visible: "optional"
      },
      {
        path: "parentGrantHash",
        label: "Parent grant hash",
        format: "raw",
        visible: { ifNotIn: [ZERO_DELEGATION_PARENT] }
      }
    ]
  }
] as const satisfies readonly {
  $id: string
  label: string
  fields: readonly DelegationDisplayField[]
}[]

/** Deployment entries are applicability constraints, not deployment attestations.
 * Publish only after verifying code on every chain included in a registry submission. */
export function getDelegationClearSigningDescriptor(
  chainIds: readonly number[]
) {
  if (
    chainIds.length === 0 ||
    chainIds.some((id) => !Number.isSafeInteger(id) || id <= 0)
  ) {
    throw new Error("At least one valid deployment chain is required.")
  }
  return {
    $schema: "https://eips.ethereum.org/assets/eip-7730/erc7730-v2.schema.json",
    context: {
      eip712: {
        domain: {
          name: "ERC-8128 Delegation",
          version: "1",
          verifyingContract: DELEGATION_VERIFIER_ADDRESS
        },
        deployments: [...new Set(chainIds)].map((chainId) => ({
          chainId,
          address: DELEGATION_VERIFIER_ADDRESS
        }))
      }
    },
    metadata: { owner: "ERC-8128 Delegation" },
    display: {
      formats: {
        [DELEGATION_TYPE_STRING]: {
          intent: "Authorize delegated access",
          // Empty .[] placeholders fail in the registry's Sourcify runner.
          // Audiences are nonempty by protocol; permissions may be empty, so
          // retain their exact values in the fields and refer to that list here.
          interpolatedIntent:
            "Allow {delegate} to act on behalf of {issuer} at {audiences.[]}, with the listed permissions, from {validAfter} until {validUntil}. Allow up to {remainingDelegations} further levels of delegation. Each request may remain valid for {maxRequestValiditySeconds}. This grant requires single-use requests: {requireNonReplayable}. Additional signed request requirements and any parent authorization still apply.",
          fields: [
            // Standard literal metadata: explains the operation without replacing
            // any signed field or adding display-only text to the signed message.
            {
              label: "You are allowing",
              value:
                "The delegate to send requests on your behalf to the listed services, within the listed permissions and time limits.",
              format: "raw"
            } as const,
            ...groups
          ] as const
        }
      }
    }
  }
}

/** Render only this descriptor's supported formats, after exact context matching. */
export function formatDelegationAuthorization(typedData: DelegationTypedData) {
  validateDelegationStructure({
    ...typedData.message,
    epoch: Number(typedData.message.epoch),
    validAfter: Number(typedData.message.validAfter),
    validUntil: Number(typedData.message.validUntil)
  })
  const descriptor = getDelegationClearSigningDescriptor([
    typedData.domain.chainId
  ])
  const domain = descriptor.context.eip712.domain
  if (
    typedData.primaryType !== "Delegation" ||
    typedData.domain.name !== domain.name ||
    typedData.domain.version !== domain.version ||
    typedData.domain.verifyingContract.toLowerCase() !==
      domain.verifyingContract.toLowerCase() ||
    typedData.types.Delegation.length !== DELEGATION_TYPES.Delegation.length ||
    typedData.types.Delegation.some(
      (field, index) =>
        field.name !== DELEGATION_TYPES.Delegation[index]?.name ||
        field.type !== DELEGATION_TYPES.Delegation[index]?.type
    )
  )
    throw new Error("Delegation does not match the clear-signing descriptor.")
  const format = descriptor.display.formats[DELEGATION_TYPE_STRING]
  const displayGroups = formatDelegationAuthorizationFields(typedData.message)
  const displayFields = displayGroups.flatMap((group) => group.fields)
  let interpolationFailed = false
  // Replace only placeholders in the template, never braces in a signed value.
  const interpolatedIntent = format.interpolatedIntent.replace(
    /\{([^{}]+)\}/g,
    (_, path: string) => {
      const values = displayFields
        .filter((field) => field.path === path.replace(/\.\[\]$/, ""))
        .map((field) => field.value)
      if (values.length === 0) interpolationFailed = true
      return values.join(" and ")
    }
  )
  return {
    intent: format.intent,
    interpolatedIntent: interpolationFailed ? undefined : interpolatedIntent,
    introduction: {
      label: format.fields[0].label,
      value: format.fields[0].value
    },
    groups: displayGroups
  }
}

/** Format known fields for a request preview, without claiming a validated grant.
 * Missing fields are omitted, not invented. Use formatDelegationAuthorization
 * for complete typed data so descriptor/context validation remains mandatory. */
export function formatDelegationAuthorizationFields(
  message: Partial<Delegation | DelegationTypedData["message"]>
) {
  return groups.flatMap((entry) => {
    const groupFields: readonly DelegationDisplayField[] = entry.fields
    const resolvedFields = groupFields.flatMap((field) => {
      const key =
        field.path === "audiences.[]"
          ? "audiences"
          : field.path === "permissions.[]"
            ? "permissions"
            : field.path === "requiredComponents.[]"
              ? "requiredComponents"
              : field.path
      const value = message[key]
      if (value === undefined) return []
      if (
        typeof field.visible === "object" &&
        field.visible.ifNotIn.includes(String(value))
      )
        return []
      // Slice ID chooses to retain optional fields in its technical disclosure.
      return [{ field, key, value }]
    })
    return [
      {
        id: entry.$id,
        label: entry.label,
        emptyFields: resolvedFields
          .filter(({ value }) => Array.isArray(value) && value.length === 0)
          .map(({ field, key }) => ({ path: key, label: field.label })),
        fields: resolvedFields.flatMap(({ field, key, value }) => {
          if (Array.isArray(value)) {
            return value.map((item) => ({
              path: key,
              label: field.label,
              value: item
            }))
          }
          let formatted: string
          if (field.format === "date") {
            formatted = new Date(Number(value) * 1000)
              .toISOString()
              .replace("T", " ")
              .replace(".000Z", "Z")
          } else if (field.format === "duration") {
            const seconds = Number(value)
            formatted = [
              Math.floor(seconds / 3600),
              Math.floor(seconds / 60) % 60,
              seconds % 60
            ]
              .map((part) => String(part).padStart(2, "0"))
              .join(":")
          } else {
            formatted = String(value)
          }
          return [{ path: key, label: field.label, value: formatted }]
        })
      }
    ]
  })
}

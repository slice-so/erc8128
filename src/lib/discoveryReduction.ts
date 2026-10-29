import type {
  DiscoveryDocument,
  DiscoveryRoutePolicy,
  DiscoveryRoutePolicyConfig
} from "../types"
import {
  canonicalJson,
  type JsonValue,
  parseDiscoveryDocument
} from "./discoveryDocument"

const signingRoutePolicyMembers = [
  "content_digest",
  "max_depth",
  "max_validity_sec",
  "methods",
  "replayable",
  "required_components",
  "required_components_when_present"
] as const

/**
 * Reduce a discovery document to the members that change how a request is
 * signed, with sorted keys, so it is the same in every environment. Name,
 * links, chains, scopes, route authority and `delegation` are dropped; a
 * signer then applies the library's default delegation depth. Throws when the
 * result does not parse back unchanged.
 */
export function reduceDiscoveryDocumentForSigning(
  document: DiscoveryDocument
): DiscoveryDocument {
  const reducePolicy = (policy: DiscoveryRoutePolicy) => {
    const reduced: DiscoveryRoutePolicy = {}
    for (const member of signingRoutePolicyMembers) {
      if (policy[member] !== undefined) {
        Object.assign(reduced, { [member]: policy[member] })
      }
    }
    return reduced
  }
  const policies = document.route_policies
  const routePolicies: DiscoveryRoutePolicyConfig | undefined =
    policies === undefined
      ? undefined
      : Object.fromEntries(
          Object.entries(policies)
            .filter(
              (
                entry
              ): entry is [
                string,
                DiscoveryRoutePolicy | DiscoveryRoutePolicy[]
              ] => entry[1] !== undefined
            )
            .map(([route, candidate]) => [
              route,
              Array.isArray(candidate)
                ? candidate.map(reducePolicy)
                : reducePolicy(candidate)
            ])
        )
  const serialized = canonicalJson({
    ...(document.max_validity_sec === undefined
      ? {}
      : { max_validity_sec: document.max_validity_sec }),
    ...(document.invalidation_endpoint === undefined
      ? {}
      : { invalidation_endpoint: document.invalidation_endpoint }),
    ...(routePolicies === undefined ? {} : { route_policies: routePolicies })
  } as JsonValue)
  const parsed = parseDiscoveryDocument(serialized)
  if (parsed === null || canonicalJson(parsed as JsonValue) !== serialized) {
    throw new Error("ERC-8128 discovery document cannot be reduced.")
  }
  return JSON.parse(serialized) as DiscoveryDocument
}

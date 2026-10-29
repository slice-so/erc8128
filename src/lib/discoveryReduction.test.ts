import { describe, expect, test } from "bun:test"
import type { DiscoveryDocument } from "../types"
import { parseDiscoveryDocument } from "./discoveryDocument"
import { reduceDiscoveryDocumentForSigning } from "./discoveryReduction"

const parse = (value: unknown) => {
  const document = parseDiscoveryDocument(JSON.stringify(value))
  if (document === null) throw new Error("invalid test document")
  return document
}

const published = (environment: {
  origin: string
  chainId: number
  logo: string
}) =>
  parse({
    name: "Merchant",
    logo_uri: environment.logo,
    terms_uri: `${environment.origin}/terms`,
    privacy_uri: `${environment.origin}/privacy`,
    chains: [`eip155:${environment.chainId}`],
    scopes: { base: "Basic access", "orders:read": "Read orders" },
    payment_challenges: true,
    delegation: {
      max_depth: 4,
      registry_chains: [`eip155:${environment.chainId}`]
    },
    max_validity_sec: 300,
    route_policies: {
      "/v1/slicers/{id}/orders": [
        {
          methods: ["GET"],
          audience: environment.origin,
          scopes: ["orders:read"],
          max_grant_validity_sec: 3_600,
          required_components: ["x-tenant"]
        },
        { methods: ["PATCH"], content_digest: "required" }
      ],
      "/v1/feed": {
        replayable: "allowed",
        max_validity_sec: 60,
        required_components_when_present: ["content-type"],
        max_depth: 2,
        audience: environment.origin
      },
      default: { replayable: "allowed", scopes: ["base"] }
    }
  })

describe("reduceDiscoveryDocumentForSigning", () => {
  test("keeps only the members that change how a request is signed", () => {
    const reduced = reduceDiscoveryDocumentForSigning(
      published({
        origin: "https://api.merchant.example",
        chainId: 8453,
        logo: "https://merchant.example/logo.svg"
      })
    )
    // Keys in sorted order, compared as text.
    expect(JSON.stringify(reduced)).toBe(
      JSON.stringify({
        max_validity_sec: 300,
        route_policies: {
          "/v1/feed": {
            max_depth: 2,
            max_validity_sec: 60,
            replayable: "allowed",
            required_components_when_present: ["content-type"]
          },
          "/v1/slicers/{id}/orders": [
            { methods: ["GET"], required_components: ["x-tenant"] },
            { content_digest: "required", methods: ["PATCH"] }
          ],
          default: { replayable: "allowed" }
        }
      })
    )
    expect(parseDiscoveryDocument(JSON.stringify(reduced))).toEqual(reduced)
  })

  test("is the same in every environment and idempotent", () => {
    const production = reduceDiscoveryDocumentForSigning(
      published({
        origin: "https://api.merchant.example",
        chainId: 8453,
        logo: "https://merchant.example/logo.svg"
      })
    )
    const staging = reduceDiscoveryDocumentForSigning(
      published({
        origin: "https://staging-api.merchant.example",
        chainId: 84532,
        logo: "https://staging.merchant.example/logo.png"
      })
    )
    expect(JSON.stringify(staging)).toBe(JSON.stringify(production))
    expect(JSON.stringify(reduceDiscoveryDocumentForSigning(production))).toBe(
      JSON.stringify(production)
    )
  })

  test("keeps the invalidation endpoint", () => {
    expect(
      reduceDiscoveryDocumentForSigning({
        invalidation_endpoint: "https://merchant.example/invalidate",
        name: "Merchant"
      })
    ).toEqual({ invalidation_endpoint: "https://merchant.example/invalidate" })
  })

  test("drops delegation without moving its depth into the routes", () => {
    expect(
      reduceDiscoveryDocumentForSigning({
        delegation: { max_depth: 2, registry_chains: ["eip155:8453"] },
        route_policies: {
          "/deep": { max_depth: 3 },
          "/many": [{ methods: ["GET"] }, { methods: ["POST"], max_depth: 1 }]
        }
      })
    ).toEqual({
      route_policies: {
        "/deep": { max_depth: 3 },
        "/many": [{ methods: ["GET"] }, { max_depth: 1, methods: ["POST"] }]
      }
    })
    expect(
      reduceDiscoveryDocumentForSigning({
        delegation: { max_depth: 1, registry_chains: ["eip155:8453"] }
      })
    ).toEqual({})
  })

  test("reduces a document at the route and member caps", () => {
    const delegation = { max_depth: 2, registry_chains: ["eip155:8453"] }
    const keys = Object.fromEntries(
      Array.from({ length: 128 }, (_, index) => [`/r${index}`, {}])
    )
    const policies = Object.fromEntries(
      Array.from({ length: 127 }, (_, index) => [
        `/r${index}`,
        Array.from({ length: 16 }, () => ({}))
      ])
    )
    for (const route_policies of [keys, { ...policies, default: {} }]) {
      expect(
        reduceDiscoveryDocumentForSigning(parse({ delegation, route_policies }))
      ).toEqual(parse({ route_policies }))
    }
  })

  test("throws when the result would not parse back unchanged", () => {
    for (const document of [
      { route_policies: { "/a": { max_depth: 0 } } },
      { route_policies: { "/a": { methods: [] } } },
      { invalidation_endpoint: "http://merchant.example/invalidate" }
    ] as DiscoveryDocument[]) {
      expect(() => reduceDiscoveryDocumentForSigning(document)).toThrow(
        "cannot be reduced"
      )
    }
  })
})

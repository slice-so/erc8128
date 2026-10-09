import { describe, expect, test } from "bun:test"
import {
  discoveryRoutePolicyToRoutePolicy,
  formatDiscoveryDocument,
  parseDiscoveryDocument
} from "./discoveryDocument"
import { matchRoutePolicy } from "./matchRoutePolicy"

describe("ERC-8128 discovery", () => {
  test("ignores logo metadata rather than advertising or validating app artwork", () => {
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          name: "App",
          logo_uri: { unsupported: true }
        })
      )
    ).toEqual({ name: "App" })
    const resource = { name: "App", logoUri: "https://app.example/logo.svg" }
    expect(formatDiscoveryDocument({ resource })).toEqual({ name: "App" })
  })
  test("accepts loopback resource URLs only when explicitly enabled, without weakening other URLs", () => {
    const local = {
      name: "Local app",
      terms_uri: "http://localhost:3001/terms"
    }
    expect(parseDiscoveryDocument(JSON.stringify(local))).toBeNull()
    const config = { resource: { name: local.name, termsUri: local.terms_uri } }
    expect(() => formatDiscoveryDocument(config)).toThrow()
    expect(
      formatDiscoveryDocument(config, { allowLoopbackResourceUris: true })
    ).toEqual(local)
    expect(
      parseDiscoveryDocument(JSON.stringify(local), {
        allowLoopbackResourceUris: true
      })
    ).toEqual(local)
    for (const url of [
      "http://public.example/terms",
      "http://localhost.evil.example/terms",
      "http://user@localhost/terms",
      "http://localhost/terms#fragment"
    ]) {
      expect(
        parseDiscoveryDocument(JSON.stringify({ terms_uri: url }), {
          allowLoopbackResourceUris: true
        })
      ).toBeNull()
    }
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          invalidation_endpoint: "http://localhost/invalidate"
        }),
        { allowLoopbackResourceUris: true }
      )
    ).toBeNull()
  })
  test("ignores the removed account_verification members", () => {
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          account_verification: "eoa-only",
          chains: ["eip155:1"],
          route_policies: {
            "/orders": {
              account_verification: "universal",
              replayable: "allowed"
            }
          }
        })
      )
    ).toEqual({
      chains: ["eip155:1"],
      route_policies: { "/orders": { replayable: "allowed" } }
    })
  })

  test("formats the final flat document and snake-case policies", () => {
    expect(
      formatDiscoveryDocument({
        delegation: { maxDepth: 2, registryChains: [8453] },
        maxValiditySec: 60,
        paymentChallenges: true,
        permissions: { "orders:create": "Create an order" },
        resource: {
          name: "Merchant",
          privacyUri: "https://merchant.example/privacy",
          termsUri: "https://merchant.example/terms"
        },
        routePolicy: {
          "/orders": {
            additionalRequestBoundComponents: ["x-tenant"],
            requiredCoveredHeadersWhenPresent: ["content-digest"],
            authority: {
              audience: "https://merchant.example",
              maxDepth: 2,
              maxGrantValiditySec: 3_600,
              permissions: ["orders:create"]
            },
            contentDigest: "require",
            methods: ["POST"],
            replayable: false
          }
        },
        supportedChains: [1, 8453]
      })
    ).toEqual({
      chains: ["eip155:1", "eip155:8453"],
      delegation: { max_depth: 2, registry_chains: ["eip155:8453"] },
      max_validity_sec: 60,
      name: "Merchant",
      payment_challenges: true,
      permissions: { "orders:create": "Create an order" },
      privacy_uri: "https://merchant.example/privacy",
      route_policies: {
        "/orders": {
          audience: "https://merchant.example",
          content_digest: "required",
          max_depth: 2,
          max_grant_validity_sec: 3_600,
          methods: ["POST"],
          permissions: ["orders:create"],
          required_components: ["x-tenant"],
          required_components_when_present: ["content-digest"]
        }
      },
      terms_uri: "https://merchant.example/terms"
    })
  })

  test("ignores unknown document members and rejects invalid final fields", () => {
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          chains: ["eip155:1"],
          future_member: true,
          name: "Resource"
        })
      )
    ).toEqual({ chains: ["eip155:1"], name: "Resource" })
    expect(parseDiscoveryDocument(JSON.stringify({ chains: ["1"] }))).toBeNull()
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          route_policies: { default: { required_components: [] } }
        })
      )
    ).toEqual({
      route_policies: { default: { required_components: [] } }
    })
    type NestedObject = { nested?: NestedObject }
    let deeplyNested: NestedObject = {}
    const root = deeplyNested
    for (let index = 0; index < 34; index += 1) {
      deeplyNested.nested = {}
      deeplyNested = deeplyNested.nested
    }
    expect(parseDiscoveryDocument(JSON.stringify(root))).toBeNull()
  })

  test("matches method tokens case-sensitively and converts signing policy", () => {
    const document = parseDiscoveryDocument(
      JSON.stringify({
        route_policies: {
          "/orders": { methods: ["POST"], replayable: "allowed" }
        }
      })
    )
    expect(document).not.toBeNull()
    const matched = matchRoutePolicy(
      "POST",
      "/orders",
      document?.route_policies
    )
    expect(matched?.replayable).toBe("allowed")
    expect(
      matchRoutePolicy("post", "/orders", document?.route_policies)
    ).toBeUndefined()
    expect(discoveryRoutePolicyToRoutePolicy(matched)?.replayable).toBe(true)
  })

  test("round-trips conditional covered components without making them mandatory", () => {
    const document = formatDiscoveryDocument({
      routePolicy: {
        "/optional-body": {
          additionalRequestBoundComponents: ["x-tenant"],
          requiredCoveredHeadersWhenPresent: ["content-digest"]
        }
      }
    })
    const matched = matchRoutePolicy(
      "POST",
      "/optional-body",
      document.route_policies
    )

    expect(discoveryRoutePolicyToRoutePolicy(matched)).toMatchObject({
      additionalRequestBoundComponents: [{ name: "x-tenant" }],
      requiredCoveredHeadersWhenPresent: [{ name: "content-digest" }]
    })
  })

  test("rejects non-header conditional covered components", () => {
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          route_policies: {
            default: { required_components_when_present: ["@query"] }
          }
        })
      )
    ).toBeNull()
    expect(() =>
      formatDiscoveryDocument({
        routePolicy: {
          default: { requiredCoveredHeadersWhenPresent: ["@query"] }
        }
      })
    ).toThrow(
      "requiredCoveredHeadersWhenPresent must contain request-header components."
    )
  })

  test("preserves standalone route delegation depth", () => {
    const document = parseDiscoveryDocument(
      JSON.stringify({
        route_policies: { "/agent": { max_depth: 2, methods: ["POST"] } }
      })
    )
    const matched = matchRoutePolicy("POST", "/agent", document?.route_policies)
    expect(matched).toEqual({ max_depth: 2, methods: ["POST"] })
    expect(discoveryRoutePolicyToRoutePolicy(matched)).toMatchObject({
      maxDelegationDepth: 2
    })
  })

  test("preserves independent ERC-8395 authority constraints", () => {
    expect(
      discoveryRoutePolicyToRoutePolicy({
        permissions: ["orders:create"]
      })?.authority
    ).toEqual({ permissions: ["orders:create"] })
    expect(
      discoveryRoutePolicyToRoutePolicy({
        audience: "https://merchant.example"
      })?.authority
    ).toEqual({ audience: "https://merchant.example" })
    expect(
      discoveryRoutePolicyToRoutePolicy({
        max_grant_validity_sec: 3_600
      })?.authority
    ).toEqual({ maxGrantValiditySec: 3_600 })
  })

  test("allows replayable discovery with separately implemented invalidation", () => {
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          route_policies: { default: { replayable: "allowed" } }
        })
      )
    ).toEqual({ route_policies: { default: { replayable: "allowed" } } })
  })

  test("says nothing for a route requiring a nonce, and accepts only allowed", () => {
    const formatted = formatDiscoveryDocument({
      routePolicy: {
        "/orders": { replayable: false },
        "/feed": { replayable: true }
      }
    })
    expect(formatted.route_policies).toEqual({
      "/orders": {},
      "/feed": { replayable: "allowed" }
    })
    expect(
      discoveryRoutePolicyToRoutePolicy(
        matchRoutePolicy("GET", "/orders", formatted.route_policies)
      )?.replayable
    ).toBeUndefined()
    for (const replayable of ["either", "forbidden", true])
      expect(
        parseDiscoveryDocument(
          JSON.stringify({ route_policies: { default: { replayable } } })
        )
      ).toBeNull()
    // The former member is an unrecognized one, ignored.
    expect(
      parseDiscoveryDocument(
        JSON.stringify({ route_policies: { default: { replay: "either" } } })
      )
    ).toEqual({ route_policies: { default: {} } })
  })

  test("bounds route permissions at 32 distinct Tokens and requires canonical HTTPS audiences", () => {
    const routePermissions = (permissions: unknown) =>
      parseDiscoveryDocument(
        JSON.stringify({ route_policies: { default: { permissions } } })
      )?.route_policies?.default
    const scopes = (count: number) =>
      Array.from({ length: count }, (_, index) => `scope${index}`)
    expect(routePermissions(scopes(32))).toEqual({ permissions: scopes(32) })
    for (const invalid of [
      scopes(33),
      [],
      ["orders:create", "orders:create"],
      [`a${"b".repeat(256)}`],
      ["9lives"],
      "orders:create"
    ]) {
      expect(routePermissions(invalid)).toEqual({})
    }
    for (const audience of [
      "http://merchant.example",
      "https://merchant.example/",
      "https://*.merchant.example",
      "https://merchant.example:443",
      "https://Merchant.example",
      "https://bücher.example",
      "https://merchant.example.",
      "https://user@merchant.example",
      "https://merchant.example?query",
      "https://merchant.example#fragment",
      "http://localhost:3000"
    ]) {
      expect(
        parseDiscoveryDocument(
          JSON.stringify({
            route_policies: { default: { audience, replayable: "allowed" } }
          })
        )?.route_policies?.default
      ).toEqual({ replayable: "allowed" })
    }
    expect(() =>
      formatDiscoveryDocument({
        routePolicy: { default: { authority: { permissions: scopes(33) } } }
      })
    ).toThrow("discovery configuration is invalid")
  })

  test("ignores invalid ERC-8395 route extensions independently", () => {
    expect(
      parseDiscoveryDocument(
        JSON.stringify({
          route_policies: {
            "/orders": {
              audience: "http://merchant.example",
              max_depth: 0,
              max_grant_validity_sec: "60",
              methods: ["POST"],
              permissions: ["not a token"],
              replayable: "allowed"
            }
          }
        })
      )
    ).toEqual({
      route_policies: {
        "/orders": { methods: ["POST"], replayable: "allowed" }
      }
    })
    // An invalid max_depth never advertises delegated support.
    for (const maxDepth of [0, -1, 1.5, "2", 9_007_199_254_740_992]) {
      const matched = matchRoutePolicy(
        "GET",
        "/agent",
        parseDiscoveryDocument(
          JSON.stringify({
            route_policies: { "/agent": { max_depth: maxDepth } }
          })
        )?.route_policies
      )
      expect(matched).toEqual({})
      expect(discoveryRoutePolicyToRoutePolicy(matched)).not.toHaveProperty(
        "maxDelegationDepth"
      )
    }
  })
})

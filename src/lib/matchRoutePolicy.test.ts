import { describe, expect, test } from "bun:test"
import type { RoutePolicyConfig } from "../types"
import { matchRoutePolicy } from "./matchRoutePolicy"

describe("matchRoutePolicy", () => {
  const policies: RoutePolicyConfig = {
    "/api/auth/session": [
      {
        methods: ["POST"],
        nonce: "optional",
        classBoundPolicies: [["@authority"]]
      },
      { methods: ["GET"], nonce: "optional" }
    ],
    "/api/public": { nonce: "required" },
    "/api/admin": { methods: ["DELETE"], nonce: "required" }
  }

  test("exact path match selects the method-specific policy", () => {
    expect(matchRoutePolicy("POST", "/api/auth/session", policies)).toEqual({
      methods: ["POST"],
      nonce: "optional",
      classBoundPolicies: [["@authority"]]
    })
  })

  test("matches methods case-sensitively", () => {
    expect(
      matchRoutePolicy("post", "/api/auth/session", policies)
    ).toBeUndefined()
  })

  test("different method on the same path returns that method's policy", () => {
    expect(matchRoutePolicy("GET", "/api/auth/session", policies)).toEqual({
      methods: ["GET"],
      nonce: "optional"
    })
  })

  test("methodless path policy applies to any method", () => {
    expect(matchRoutePolicy("GET", "/api/public", policies)).toEqual({
      nonce: "required"
    })
  })

  test("method-specific entry beats a methodless fallback on the same path", () => {
    const withBoth: RoutePolicyConfig = {
      ...policies,
      "/api/profile": [
        { nonce: "required" },
        { methods: ["POST"], nonce: "optional" }
      ]
    }
    expect(matchRoutePolicy("POST", "/api/profile", withBoth)).toEqual({
      methods: ["POST"],
      nonce: "optional"
    })
    expect(matchRoutePolicy("GET", "/api/profile", withBoth)).toEqual({
      nonce: "required"
    })
  })

  test("returns undefined when no match found", () => {
    expect(matchRoutePolicy("GET", "/unknown", policies)).toBeUndefined()
  })

  test("returns undefined when policies is undefined", () => {
    expect(matchRoutePolicy("GET", "/anything", undefined)).toBeUndefined()
  })

  test("returns undefined for empty policies", () => {
    expect(matchRoutePolicy("GET", "/anything", {})).toBeUndefined()
  })

  // ─── Glob path patterns ─────────────────────────────────────

  describe("glob path patterns", () => {
    const globPolicies: RoutePolicyConfig = {
      "/api/admin/*": { methods: ["GET"], nonce: "required" },
      "/api/admin/users": { methods: ["POST"], nonce: "optional" },
      "/api/admin/users/*": {
        methods: ["GET"],
        nonce: "optional",
        classBoundPolicies: [["@authority"]]
      },
      "/api/public/*": { nonce: "optional" }
    }

    test("glob matches sub-path", () => {
      expect(matchRoutePolicy("GET", "/api/admin/roles", globPolicies)).toEqual(
        {
          methods: ["GET"],
          nonce: "required"
        }
      )
    })

    test("glob matches deeply nested paths", () => {
      expect(
        matchRoutePolicy("GET", "/api/admin/roles/123/edit", globPolicies)
      ).toEqual({
        methods: ["GET"],
        nonce: "required"
      })
    })

    test("exact path takes priority over glob", () => {
      expect(
        matchRoutePolicy("POST", "/api/admin/users", globPolicies)
      ).toEqual({
        methods: ["POST"],
        nonce: "optional"
      })
    })

    test("longer glob prefix wins over shorter", () => {
      expect(
        matchRoutePolicy("GET", "/api/admin/users/123", globPolicies)
      ).toEqual({
        methods: ["GET"],
        nonce: "optional",
        classBoundPolicies: [["@authority"]]
      })
    })

    test("methodless glob works for any method", () => {
      expect(
        matchRoutePolicy("DELETE", "/api/public/data", globPolicies)
      ).toEqual({
        nonce: "optional"
      })
    })

    test("glob does not match the prefix itself (no trailing slash)", () => {
      expect(
        matchRoutePolicy("GET", "/api/admin", globPolicies)
      ).toBeUndefined()
    })

    test("longer glob prefix wins over shorter", () => {
      const mixed: RoutePolicyConfig = {
        "/api/data/*": { nonce: "required" },
        "/api/data/items/*": { nonce: "optional" }
      }
      expect(matchRoutePolicy("GET", "/api/data/item", mixed)).toEqual({
        nonce: "required"
      })
      expect(matchRoutePolicy("POST", "/api/data/items/1", mixed)).toEqual({
        nonce: "optional"
      })
    })

    test("default policy is used when no exact or glob match is found", () => {
      const withDefault: RoutePolicyConfig = {
        ...globPolicies,
        default: { nonce: "required" }
      }

      expect(matchRoutePolicy("PATCH", "/unmatched", withDefault)).toEqual({
        nonce: "required"
      })
    })

    test("default is not used when an exact path exists but its methods do not match", () => {
      const withDefault: RoutePolicyConfig = {
        "/verify": [
          { methods: ["DELETE"], nonce: "required" },
          { methods: ["POST", "PUT"], classBoundPolicies: [["@authority"]] }
        ],
        default: { nonce: "optional", classBoundPolicies: [["@authority"]] }
      }

      expect(matchRoutePolicy("GET", "/verify", withDefault)).toBeUndefined()
    })

    test("a more specific glob blocks fallback to a shorter glob when methods do not match", () => {
      const policies: RoutePolicyConfig = {
        "/api/*": { nonce: "optional" },
        "/api/orders/*": { methods: ["POST"], nonce: "required" }
      }

      expect(matchRoutePolicy("GET", "/api/orders/1", policies)).toBeUndefined()
    })
  })

  describe("path templates", () => {
    const templates: RoutePolicyConfig = {
      "/v1/slicers/{id}/orders": { nonce: "required" },
      "/v1/slicers/{id}": { nonce: "optional" }
    }

    test("a parameter matches exactly one non-empty segment", () => {
      expect(
        matchRoutePolicy("GET", "/v1/slicers/12/orders", templates)
      ).toEqual({ nonce: "required" })
      expect(
        matchRoutePolicy("GET", "/v1/slicers/a%2Fb%20c/orders", templates)
      ).toEqual({ nonce: "required" })
      for (const pathname of [
        "/v1/slicers//orders",
        "/v1/slicers/1/2/orders",
        "/v1/slicers/",
        "/v1/slicers"
      ]) {
        expect(matchRoutePolicy("GET", pathname, templates)).toBeUndefined()
      }
    })

    test("literals compare case-sensitively on the raw pathname", () => {
      expect(
        matchRoutePolicy("GET", "/v1/Slicers/12/orders", templates)
      ).toBeUndefined()
      expect(
        matchRoutePolicy("GET", "/v1/slicers/12/%6Frders", templates)
      ).toBeUndefined()
    })

    test("the segment count must match, including a trailing slash", () => {
      const policies: RoutePolicyConfig = {
        "/items/{id}/": { nonce: "optional" }
      }
      expect(matchRoutePolicy("GET", "/items/1/", policies)).toEqual({
        nonce: "optional"
      })
      expect(matchRoutePolicy("GET", "/items/1", policies)).toBeUndefined()
    })

    test("an exact key beats a template, which beats a prefix and default", () => {
      const policies: RoutePolicyConfig = {
        "/v1/slicers/{id}": { nonce: "required" },
        "/v1/slicers/me": { nonce: "optional" },
        "/v1/*": { maxValiditySec: 30 },
        default: { maxValiditySec: 10 }
      }
      expect(matchRoutePolicy("GET", "/v1/slicers/me", policies)).toEqual({
        nonce: "optional"
      })
      expect(matchRoutePolicy("GET", "/v1/slicers/1", policies)).toEqual({
        nonce: "required"
      })
      expect(matchRoutePolicy("GET", "/v1/slicers/1/x", policies)).toEqual({
        maxValiditySec: 30
      })
      expect(matchRoutePolicy("GET", "/v2/slicers/1", policies)).toEqual({
        maxValiditySec: 10
      })
    })

    test("more literal segments win, and on a tie the leftmost literal", () => {
      const policies: RoutePolicyConfig = {
        "/{a}/{b}/c": { maxValiditySec: 1 },
        "/{a}/b/{c}": { maxValiditySec: 2 },
        "/a/{b}/{c}": { maxValiditySec: 3 },
        "/{a}/b/c": { maxValiditySec: 4 }
      }
      expect(matchRoutePolicy("GET", "/a/b/c", policies)).toEqual({
        maxValiditySec: 4
      })
      expect(matchRoutePolicy("GET", "/a/b/x", policies)).toEqual({
        maxValiditySec: 3
      })
      expect(matchRoutePolicy("GET", "/x/b/x", policies)).toEqual({
        maxValiditySec: 2
      })
      expect(matchRoutePolicy("GET", "/x/x/c", policies)).toEqual({
        maxValiditySec: 1
      })
    })

    test("identical shapes in an unvalidated config take the first key", () => {
      const policies: RoutePolicyConfig = {
        "/a/{x}": { maxValiditySec: 1 },
        "/a/{y}": { maxValiditySec: 2 }
      }
      expect(matchRoutePolicy("GET", "/a/1", policies)).toEqual({
        maxValiditySec: 1
      })
    })

    test("a template without the method's policy gives none", () => {
      const policies: RoutePolicyConfig = {
        "/orders/{id}": { methods: ["PATCH"], nonce: "required" },
        "/orders/*": { nonce: "optional" },
        default: { nonce: "optional" }
      }
      expect(matchRoutePolicy("GET", "/orders/1", policies)).toBeUndefined()
      expect(matchRoutePolicy("PATCH", "/orders/1", policies)).toEqual({
        methods: ["PATCH"],
        nonce: "required"
      })
    })

    test("malformed templates never match", () => {
      const policies: RoutePolicyConfig = {
        "/a{id}": { nonce: "optional" },
        "/b/{}": { nonce: "optional" },
        "/c/{a-b}": { nonce: "optional" },
        "/d/{id}x": { nonce: "optional" },
        "/e/{id}/*": { nonce: "optional" },
        "/f/{id}/{id}": { nonce: "optional" },
        default: { nonce: "required" }
      }
      for (const pathname of [
        "/a1",
        "/b/1",
        "/c/1",
        "/d/1x",
        "/e/1/2",
        "/f/1/2"
      ]) {
        expect(matchRoutePolicy("GET", pathname, policies)).toEqual({
          nonce: "required"
        })
      }
    })
  })
})

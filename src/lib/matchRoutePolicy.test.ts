import { describe, expect, test } from "bun:test"
import type { RoutePolicyConfig } from "../types"
import { matchRoutePolicy } from "./matchRoutePolicy"

describe("matchRoutePolicy", () => {
  const policies: RoutePolicyConfig = {
    "/api/auth/session": [
      {
        methods: ["POST"],
        replayable: true,
        classBoundPolicies: [["@authority"]]
      },
      { methods: ["GET"], replayable: true }
    ],
    "/api/public": { replayable: false },
    "/api/admin": { methods: ["DELETE"], replayable: false }
  }

  test("exact path match selects the method-specific policy", () => {
    expect(matchRoutePolicy("POST", "/api/auth/session", policies)).toEqual({
      methods: ["POST"],
      replayable: true,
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
      replayable: true
    })
  })

  test("methodless path policy applies to any method", () => {
    expect(matchRoutePolicy("GET", "/api/public", policies)).toEqual({
      replayable: false
    })
  })

  test("method-specific entry beats a methodless fallback on the same path", () => {
    const withBoth = {
      ...policies,
      "/api/profile": [
        { replayable: false },
        { methods: ["POST"], replayable: true }
      ]
    }
    expect(matchRoutePolicy("POST", "/api/profile", withBoth)).toEqual({
      methods: ["POST"],
      replayable: true
    })
    expect(matchRoutePolicy("GET", "/api/profile", withBoth)).toEqual({
      replayable: false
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
      "/api/admin/*": { methods: ["GET"], replayable: false },
      "/api/admin/users": { methods: ["POST"], replayable: true },
      "/api/admin/users/*": {
        methods: ["GET"],
        replayable: true,
        classBoundPolicies: [["@authority"]]
      },
      "/api/public/*": { replayable: true }
    }

    test("glob matches sub-path", () => {
      expect(matchRoutePolicy("GET", "/api/admin/roles", globPolicies)).toEqual(
        {
          methods: ["GET"],
          replayable: false
        }
      )
    })

    test("glob matches deeply nested paths", () => {
      expect(
        matchRoutePolicy("GET", "/api/admin/roles/123/edit", globPolicies)
      ).toEqual({
        methods: ["GET"],
        replayable: false
      })
    })

    test("exact path takes priority over glob", () => {
      expect(
        matchRoutePolicy("POST", "/api/admin/users", globPolicies)
      ).toEqual({
        methods: ["POST"],
        replayable: true
      })
    })

    test("longer glob prefix wins over shorter", () => {
      expect(
        matchRoutePolicy("GET", "/api/admin/users/123", globPolicies)
      ).toEqual({
        methods: ["GET"],
        replayable: true,
        classBoundPolicies: [["@authority"]]
      })
    })

    test("methodless glob works for any method", () => {
      expect(
        matchRoutePolicy("DELETE", "/api/public/data", globPolicies)
      ).toEqual({
        replayable: true
      })
    })

    test("glob does not match the prefix itself (no trailing slash)", () => {
      expect(
        matchRoutePolicy("GET", "/api/admin", globPolicies)
      ).toBeUndefined()
    })

    test("longer glob prefix wins over shorter", () => {
      const mixed = {
        "/api/data/*": { replayable: false },
        "/api/data/items/*": { replayable: true }
      }
      expect(matchRoutePolicy("GET", "/api/data/item", mixed)).toEqual({
        replayable: false
      })
      expect(matchRoutePolicy("POST", "/api/data/items/1", mixed)).toEqual({
        replayable: true
      })
    })

    test("default policy is used when no exact or glob match is found", () => {
      const withDefault: RoutePolicyConfig = {
        ...globPolicies,
        default: { replayable: false }
      }

      expect(matchRoutePolicy("PATCH", "/unmatched", withDefault)).toEqual({
        replayable: false
      })
    })

    test("default is not used when an exact path exists but its methods do not match", () => {
      const withDefault: RoutePolicyConfig = {
        "/verify": [
          { methods: ["DELETE"], replayable: false },
          { methods: ["POST", "PUT"], classBoundPolicies: [["@authority"]] }
        ],
        default: { replayable: true, classBoundPolicies: [["@authority"]] }
      }

      expect(matchRoutePolicy("GET", "/verify", withDefault)).toBeUndefined()
    })

    test("a more specific glob blocks fallback to a shorter glob when methods do not match", () => {
      const policies: RoutePolicyConfig = {
        "/api/*": { replayable: true },
        "/api/orders/*": { methods: ["POST"], replayable: false }
      }

      expect(matchRoutePolicy("GET", "/api/orders/1", policies)).toBeUndefined()
    })
  })

  describe("path templates", () => {
    const templates: RoutePolicyConfig = {
      "/v1/slicers/{id}/orders": { replayable: false },
      "/v1/slicers/{id}": { replayable: true }
    }

    test("a parameter matches exactly one non-empty segment", () => {
      expect(
        matchRoutePolicy("GET", "/v1/slicers/12/orders", templates)
      ).toEqual({ replayable: false })
      expect(
        matchRoutePolicy("GET", "/v1/slicers/a%2Fb%20c/orders", templates)
      ).toEqual({ replayable: false })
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
        "/items/{id}/": { replayable: true }
      }
      expect(matchRoutePolicy("GET", "/items/1/", policies)).toEqual({
        replayable: true
      })
      expect(matchRoutePolicy("GET", "/items/1", policies)).toBeUndefined()
    })

    test("an exact key beats a template, which beats a prefix and default", () => {
      const policies: RoutePolicyConfig = {
        "/v1/slicers/{id}": { replayable: false },
        "/v1/slicers/me": { replayable: true },
        "/v1/*": { maxValiditySec: 30 },
        default: { maxValiditySec: 10 }
      }
      expect(matchRoutePolicy("GET", "/v1/slicers/me", policies)).toEqual({
        replayable: true
      })
      expect(matchRoutePolicy("GET", "/v1/slicers/1", policies)).toEqual({
        replayable: false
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
        "/orders/{id}": { methods: ["PATCH"], replayable: false },
        "/orders/*": { replayable: true },
        default: { replayable: true }
      }
      expect(matchRoutePolicy("GET", "/orders/1", policies)).toBeUndefined()
      expect(matchRoutePolicy("PATCH", "/orders/1", policies)).toEqual({
        methods: ["PATCH"],
        replayable: false
      })
    })

    test("malformed templates never match", () => {
      const policies: RoutePolicyConfig = {
        "/a{id}": { replayable: true },
        "/b/{}": { replayable: true },
        "/c/{a-b}": { replayable: true },
        "/d/{id}x": { replayable: true },
        "/e/{id}/*": { replayable: true },
        "/f/{id}/{id}": { replayable: true },
        default: { replayable: false }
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
          replayable: false
        })
      }
    })
  })
})

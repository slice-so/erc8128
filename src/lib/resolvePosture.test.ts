import { describe, expect, test } from "bun:test"
import { resolvePosture } from "./resolvePosture"

describe("resolvePosture", () => {
  test("applies the final discovery coverage and replay fields", () => {
    expect(
      resolvePosture(
        "POST",
        "/resource",
        {
          max_validity_sec: 40,
          route_policies: {
            "/resource": {
              methods: ["POST"],
              required_components: ["x-tenant"],
              replay: "non-replayable",
              content_digest: "required"
            }
          }
        },
        { components: ["x-client"], contentDigest: "auto" },
        "replayable"
      )
    ).toEqual({
      binding: "request-bound",
      components: [{ name: "x-client" }, { name: "x-tenant" }],
      replay: "non-replayable",
      contentDigest: "recompute",
      defaultTtlSeconds: 60,
      maximumTtlSeconds: 40
    })
  })

  test("does not case-fold discovery methods", () => {
    expect(
      resolvePosture(
        "post",
        "/resource",
        {
          route_policies: {
            "/resource": {
              methods: ["POST"],
              replay: "non-replayable"
            }
          }
        },
        {},
        "replayable"
      ).replay
    ).toBe("non-replayable")
  })

  test("keeps a Replayable window within 60 seconds unless the server offers invalidation", () => {
    const route = {
      route_policies: { "/feed": { replay: "either" as const } },
      max_validity_sec: 300
    }
    expect(
      resolvePosture("GET", "/feed", route, {}, "replayable")
    ).toMatchObject({ replay: "replayable", maximumTtlSeconds: 60 })
    expect(
      resolvePosture(
        "GET",
        "/feed",
        {
          ...route,
          invalidation_endpoint: "https://api.example/signatures/invalidate"
        },
        {},
        "replayable"
      )
    ).toMatchObject({ replay: "replayable", maximumTtlSeconds: 300 })
    expect(
      resolvePosture("GET", "/feed", route, {}, "non-replayable")
    ).toMatchObject({ replay: "non-replayable", maximumTtlSeconds: 300 })
  })
})

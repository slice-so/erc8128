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
})

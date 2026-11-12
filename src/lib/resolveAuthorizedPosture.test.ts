import { describe, expect, test } from "bun:test"
import type { ComponentIdentifier, RoutePolicy, SignOptions } from "../types"
import { resolveAuthorizedPosture } from "./resolveAuthorizedPosture"

const structuredComponent: ComponentIdentifier = {
  name: "x-dictionary",
  params: { key: "tenant", sf: true }
}

const resolve = (routePolicy: RoutePolicy) =>
  resolveAuthorizedPosture({
    authorizationPolicy: {
      binding: "class-bound",
      components: [structuredComponent],
      preferReplayable: false,
      ttlSeconds: 60
    },
    routePolicy
  })

describe("resolveAuthorizedPosture structural component policies", () => {
  test("accepts an object-form class-bound policy", () => {
    expect(
      resolve({ classBoundPolicies: [[structuredComponent]] })
    ).toMatchObject({
      binding: "class-bound",
      components: [{ name: "@authority" }, structuredComponent]
    })
  })

  test("selects the nested policy with the matching sf and key parameters", () => {
    const result = resolve({
      classBoundPolicies: [
        [{ name: "x-dictionary", params: { sf: true } }, "x-extra"],
        [structuredComponent]
      ]
    })

    expect(result.binding).toBe("class-bound")
    expect(result.components).toEqual([
      { name: "@authority" },
      structuredComponent
    ])
  })

  test("includes unconditional route components in class-bound posture", () => {
    const result = resolve({
      classBoundPolicies: [[structuredComponent]],
      additionalRequestBoundComponents: ["x-tenant"]
    })

    expect(result.components).toEqual([
      { name: "@authority" },
      structuredComponent,
      { name: "x-tenant" }
    ])
  })
})

describe("resolveAuthorizedPosture replay", () => {
  const replayableAuthorization = {
    binding: "request-bound" as const,
    components: [],
    preferReplayable: true,
    ttlSeconds: 300
  }

  test("caps a Replayable window at 60 seconds without early invalidation", () => {
    expect(
      resolveAuthorizedPosture({
        authorizationPolicy: replayableAuthorization,
        routePolicy: { nonce: "optional" }
      })
    ).toMatchObject({ replay: "replayable", ttlSeconds: 60 })
  })

  test("keeps the authorized window when the destination offers invalidation", () => {
    expect(
      resolveAuthorizedPosture({
        authorizationPolicy: replayableAuthorization,
        invalidationAvailable: true,
        routePolicy: { nonce: "optional" }
      })
    ).toMatchObject({ replay: "replayable", ttlSeconds: 300 })
  })

  test("reads replayable as the nonce option it stands for", () => {
    const replay = (requestOptions: SignOptions, preferReplayable: boolean) =>
      resolveAuthorizedPosture({
        authorizationPolicy: replayableAuthorization,
        preferReplayable,
        requestOptions,
        routePolicy: { nonce: "optional" }
      }).replay
    expect(replay({ nonce: null }, false)).toBe("replayable")
    expect(replay({ replayable: true }, false)).toBe("replayable")
    expect(replay({ nonce: "given" }, true)).toBe("non-replayable")
    expect(replay({ replayable: false }, true)).toBe("non-replayable")
    expect(() => replay({ replayable: false, nonce: null }, false)).toThrow(
      expect.objectContaining({ code: "INVALID_OPTIONS" })
    )
  })

  test("never caps a Non-Replayable window", () => {
    expect(
      resolveAuthorizedPosture({
        authorizationPolicy: replayableAuthorization,
        routePolicy: { nonce: "required" }
      })
    ).toMatchObject({ replay: "non-replayable", ttlSeconds: 300 })
  })
})

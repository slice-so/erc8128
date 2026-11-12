import { describe, expect, test } from "bun:test"
import { readReplayIntent, resolveReplay } from "./replayable"

describe("readReplayIntent", () => {
  test("reads what one options object asks for", () => {
    const nonce = async () => "generated"
    expect(readReplayIntent(undefined)).toBeUndefined()
    expect(readReplayIntent({})).toBeUndefined()
    expect(readReplayIntent({ nonce: null })).toBe("nonce-less")
    expect(readReplayIntent({ replayable: true })).toBe("nonce-less")
    expect(readReplayIntent({ replayable: true, nonce: null })).toBe(
      "nonce-less"
    )
    expect(readReplayIntent({ nonce: "given" })).toBe("nonce")
    expect(readReplayIntent({ nonce })).toBe("nonce")
    expect(readReplayIntent({ replayable: false })).toBe("nonce")
    expect(readReplayIntent({ replayable: false, nonce: "given" })).toBe(
      "nonce"
    )
  })

  test("refuses a contradiction inside one options object", () => {
    for (const options of [
      { replayable: true, nonce: "given" },
      { replayable: true, nonce: async () => "generated" },
      { replayable: false, nonce: null }
    ]) {
      expect(() => readReplayIntent(options)).toThrow(
        expect.objectContaining({ code: "INVALID_OPTIONS" })
      )
    }
  })
})

describe("resolveReplay", () => {
  const decide = (overrides: Partial<Parameters<typeof resolveReplay>[0]>) =>
    resolveReplay({
      call: undefined,
      client: undefined,
      preferReplayable: false,
      documentPresent: false,
      routeAllowsReplayable: false,
      ...overrides
    })
  const nonce = { nonceLess: false, byPreference: false }

  test("signs with a nonce by default", () => {
    expect(decide({})).toEqual(nonce)
    expect(
      decide({ documentPresent: true, routeAllowsReplayable: true })
    ).toEqual(nonce)
  })

  test("follows a preference unless the document refuses the route", () => {
    expect(decide({ preferReplayable: true })).toEqual({
      nonceLess: true,
      byPreference: true
    })
    expect(
      decide({
        preferReplayable: true,
        documentPresent: true,
        routeAllowsReplayable: true
      })
    ).toEqual({ nonceLess: true, byPreference: true })
    expect(decide({ preferReplayable: true, documentPresent: true })).toEqual({
      nonceLess: false,
      byPreference: true
    })
  })

  test("lets the per-call intent win over the client's and the preference", () => {
    expect(decide({ call: "nonce", preferReplayable: true })).toEqual(nonce)
    expect(decide({ call: "nonce", client: "nonce-less" })).toEqual(nonce)
    expect(decide({ call: "nonce-less", client: "nonce" })).toEqual({
      nonceLess: true,
      byPreference: false
    })
    expect(decide({ client: "nonce-less", preferReplayable: true })).toEqual({
      nonceLess: true,
      byPreference: false
    })
  })

  test("signs without a nonce on a route that takes Replayable signatures only, unless a nonce is asked for", () => {
    const route = {
      documentPresent: true,
      routeAllowsReplayable: true,
      routeRejectsNonce: true
    }
    expect(decide(route)).toEqual({ nonceLess: true, byPreference: true })
    expect(decide({ ...route, call: "nonce-less" })).toEqual({
      nonceLess: true,
      byPreference: false
    })
    expect(decide({ ...route, call: "nonce" })).toEqual(nonce)
    expect(decide({ ...route, client: "nonce" })).toEqual(nonce)
  })

  test("gives a nonce when the document refuses an explicit nonce-less request", () => {
    expect(decide({ call: "nonce-less", documentPresent: true })).toEqual(nonce)
  })
})

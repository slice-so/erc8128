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
      grantRequiresNonce: false,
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

  test("gives a nonce when the document refuses an explicit nonce-less request", () => {
    expect(decide({ call: "nonce-less", documentPresent: true })).toEqual(nonce)
    expect(
      decide({
        call: "nonce-less",
        documentPresent: true,
        grantRequiresNonce: true
      })
    ).toEqual(nonce)
  })

  test("turns a preference into a nonce under a single-use grant", () => {
    expect(
      decide({ preferReplayable: true, grantRequiresNonce: true })
    ).toEqual({ nonceLess: false, byPreference: true })
  })

  test("refuses an explicit nonce-less request under a single-use grant", () => {
    for (const intent of [
      { call: "nonce-less" as const },
      { client: "nonce-less" as const, preferReplayable: true }
    ]) {
      expect(() => decide({ ...intent, grantRequiresNonce: true })).toThrow(
        "Delegation requires non-replayable requests."
      )
    }
  })
})

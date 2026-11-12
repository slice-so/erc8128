import { describe, expect, test } from "bun:test"
import type { Hex, VerifyResult } from "../types"
import {
  applyInvalidationRequest,
  getMessageHash,
  parseInvalidationRequestContent
} from "./invalidation"

const now = 1_700_000_001
const limits = { now, clockSkewSec: 30 }
const keyid = "eip155:1:0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
const hash =
  "0x3116bc69551ce120ee93875d4f6f36ab8bf5469a5bc84ba996347b24609abd84" as const

const verified = (
  binding: "request-bound" | "class-bound" = "request-bound"
): Extract<VerifyResult, { ok: true }> => ({
  ok: true,
  principal: {
    address: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
    chainId: 1
  },
  signer: { address: "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", chainId: 1 },
  delegated: false,
  label: "request",
  components: [],
  params: { created: now - 1, expires: now + 59, keyid, tag: "erc8128" },
  replay: "replayable",
  binding,
  signature: "0x00",
  signatureBase: new Uint8Array()
})

const store = () => {
  const notBefore = new Map<string, number>()
  const invalidated = new Set<string>()
  return {
    notBefore,
    invalidated,
    raiseNotBefore: (id: string, value: number) => {
      notBefore.set(id, Math.max(notBefore.get(id) ?? 0, value))
    },
    invalidate: (id: string, messageHash: Hex) => {
      invalidated.add(`${id} ${messageHash}`)
    }
  }
}

describe("getMessageHash", () => {
  test("is the ERC-191 hash of the signature base", () => {
    // The 61-second nonce-less signature of the ERC-8128 invalidation vectors.
    const base = [
      '"@scheme": https',
      '"@authority": api.example',
      '"@method": POST',
      '"@path": /items',
      '"@query": ?view=full',
      '"content-digest": sha-256=:k6I5cakU5erL8KjSUVTNownDwccvu5kU1Hxg88toFYg=:',
      '"content-type": application/json',
      `"@signature-params": ("@scheme" "@authority" "@method" "@path" "@query" "content-digest" "content-type");created=1700000000;expires=1700000061;keyid="${keyid}";tag="erc8128"`
    ].join("\n")
    expect(getMessageHash(new TextEncoder().encode(base))).toBe(hash)
  })
})

describe("parseInvalidationRequestContent", () => {
  test("takes exactly one of not_before and message_hash", () => {
    expect(
      parseInvalidationRequestContent('{"not_before":1700000001}', limits)
    ).toEqual({
      notBefore: 1_700_000_001
    })
    expect(
      parseInvalidationRequestContent(
        new TextEncoder().encode(`{"message_hash":"${hash}"}`),
        limits
      )
    ).toEqual({ messageHash: hash })
    for (const content of [
      "",
      "null",
      "[]",
      "{}",
      `{"not_before":1700000001,"message_hash":"${hash}"}`,
      '{"not_before":1700000001,"other":true}',
      '{"other":true}'
    ]) {
      expect(parseInvalidationRequestContent(content, limits)).toBeNull()
    }
  })

  test("bounds not_before by the verifier's skew-adjusted clock", () => {
    expect(
      parseInvalidationRequestContent(`{"not_before":${now + 30}}`, limits)
    ).toEqual({ notBefore: now + 30 })
    for (const value of [`${now + 31}`, "-1", "1.5", '"1700000001"', "1e400"]) {
      expect(
        parseInvalidationRequestContent(`{"not_before":${value}}`, limits)
      ).toBeNull()
    }
  })

  test("takes a message hash as 0x and 64 lowercase hexadecimal digits", () => {
    for (const value of [
      hash.toUpperCase().replace("0X", "0x"),
      hash.slice(2),
      `${hash}00`,
      hash.slice(0, -2)
    ]) {
      expect(
        parseInvalidationRequestContent(`{"message_hash":"${value}"}`, limits)
      ).toBeNull()
    }
  })
})

describe("applyInvalidationRequest", () => {
  test("records a not-before timestamp for the request's keyid and never lowers it", async () => {
    const state = store()
    const apply = (value: number) =>
      applyInvalidationRequest({
        result: verified(),
        content: `{"not_before":${value}}`,
        contentType: "application/json; charset=utf-8",
        now,
        ...state
      })
    expect(await apply(1_700_000_001)).toEqual({
      status: 200,
      applied: { notBefore: 1_700_000_001 }
    })
    expect((await apply(1_700_000_000)).status).toBe(200)
    expect(state.notBefore.get(keyid)).toBe(1_700_000_001)
  })

  test("records one signature's hash for the request's keyid", async () => {
    const state = store()
    expect(
      await applyInvalidationRequest({
        result: verified(),
        content: `{"message_hash":"${hash}"}`,
        now,
        ...state
      })
    ).toEqual({ status: 200, applied: { messageHash: hash } })
    expect([...state.invalidated]).toEqual([`${keyid} ${hash}`])
  })

  test("answers 422 for a mechanism it does not implement and writes nothing", async () => {
    const state = store()
    expect(
      await applyInvalidationRequest({
        result: verified(),
        content: `{"message_hash":"${hash}"}`,
        now,
        raiseNotBefore: state.raiseNotBefore
      })
    ).toEqual({ status: 422 })
    expect(
      await applyInvalidationRequest({
        result: verified(),
        content: '{"not_before":1700000001}',
        now,
        invalidate: state.invalidate
      })
    ).toEqual({ status: 422 })
    expect(state.notBefore.size + state.invalidated.size).toBe(0)
  })

  test("answers 400 for content that does not conform", async () => {
    const state = store()
    for (const [content, contentType] of [
      ['{"not_before":1700000032}', "application/json"],
      ["not json", "application/json"],
      ['{"not_before":1700000001}', "text/plain"],
      ['{"not_before":1700000001}', null]
    ] as const) {
      expect(
        await applyInvalidationRequest({
          result: verified(),
          content,
          contentType,
          now,
          ...state
        })
      ).toEqual({ status: 400 })
    }
    expect(state.notBefore.size).toBe(0)
  })

  test("refuses a signature that is not Request-Bound", async () => {
    const state = store()
    expect(
      await applyInvalidationRequest({
        result: verified("class-bound"),
        content: '{"not_before":1700000001}',
        now,
        ...state
      })
    ).toEqual({ status: 401, reason: "insufficient_coverage" })
    expect(state.notBefore.size).toBe(0)
  })
})

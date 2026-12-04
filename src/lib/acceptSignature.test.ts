import { describe, expect, test } from "bun:test"
import {
  acceptSignatureMemberToSignOptions,
  buildAcceptSignatureHeader,
  parseAcceptSignatureHeader,
  selectAcceptSignatureRetryOptions
} from "./acceptSignature"
import { DELEGATION_COMPONENT } from "./delegation/delegationField"
import { Erc8128Error } from "./Erc8128Error"

describe("Accept-Signature", () => {
  test("advertises exact direct and delegated request-bound profiles", () => {
    const header = buildAcceptSignatureHeader({
      allowReplayable: false,
      includeDelegated: true,
      registeredDelegateProfiles: ["ecdsa-p256-sha256"],
      requestBoundRequired: [
        "@scheme",
        "@authority",
        "@method",
        "@path",
        "@query",
        "content-digest",
        "content-type"
      ]
    })
    const members = parseAcceptSignatureHeader(header)
    expect(members.map(({ tag }) => tag)).toEqual([
      "erc8128",
      "erc8128-delegated",
      "erc8128-delegated"
    ])
    expect(members[1]?.components.at(-1)).toEqual(DELEGATION_COMPONENT)
    expect(header).toContain(";keyid;created;expires")
    expect(header).toContain(';tag="erc8128";nonce')
    expect(header).toContain(';tag="erc8128-delegated";nonce')
    expect(members[2]?.alg).toBe("ecdsa-p256-sha256")
  })

  test("covers the delegation field once when the policy already requires it", () => {
    const header = buildAcceptSignatureHeader({
      allowReplayable: false,
      includeDelegated: true,
      registeredDelegateProfiles: ["ecdsa-p256-sha256"],
      requestBoundRequired: [
        "@scheme",
        "@authority",
        "@method",
        "@path",
        "@query",
        DELEGATION_COMPONENT
      ]
    })
    const members = parseAcceptSignatureHeader(header)
    expect(members.map(({ tag }) => tag)).toEqual([
      "erc8128",
      "erc8128-delegated",
      "erc8128-delegated"
    ])
    for (const member of members.slice(1)) {
      expect(member.components.at(-1)).toEqual(DELEGATION_COMPONENT)
      expect(
        member.components.filter(
          ({ name }) => name === DELEGATION_COMPONENT.name
        )
      ).toHaveLength(1)
    }
  })

  test("preserves label, order, and a server-provided nonce", () => {
    const [member] = parseAcceptSignatureHeader(
      'repair=("@scheme" "@authority" "@method" "@path" "@query" "x-route");created;expires;tag="erc8128";nonce="server-nonce"'
    )
    expect(member).toBeDefined()
    if (member === undefined) throw new Error("missing parsed member")
    const options = acceptSignatureMemberToSignOptions(member, {
      hasBody: false,
      hasQuery: false
    })
    expect(options).toEqual({
      binding: "request-bound",
      components: member?.components,
      exactComponents: true,
      label: "repair",
      nonce: "server-nonce",
      replay: "non-replayable"
    })
  })

  test("takes the request-bound components in any order, each exactly once", () => {
    const [member] = parseAcceptSignatureHeader(
      'repair=("x-route" "@query" "@path" "@method" "@authority" "@scheme");created;expires;tag="erc8128"'
    )
    expect(member?.components.map(({ name }) => name)).toEqual([
      "x-route",
      "@query",
      "@path",
      "@method",
      "@authority",
      "@scheme"
    ])
    for (const components of [
      '"@scheme" "@authority" "@method" "@path"',
      '"@query" "@scheme" "@authority" "@method" "@path" "@query"'
    ]) {
      expect(() =>
        parseAcceptSignatureHeader(
          `repair=(${components});created;expires;tag="erc8128"`
        )
      ).toThrow(Erc8128Error)
    }
  })

  test("selects registered algorithm hints only for the existing delegate profile", () => {
    const header = buildAcceptSignatureHeader({
      allowReplayable: false,
      includeDelegated: true,
      registeredDelegateProfiles: ["ecdsa-p256-sha256"],
      requestBoundRequired: [
        "@scheme",
        "@authority",
        "@method",
        "@path",
        "@query"
      ]
    })
    const requestShape = { hasBody: false, hasQuery: false }
    const members = parseAcceptSignatureHeader(header, requestShape)
    const registered = members.find(({ alg }) => alg === "ecdsa-p256-sha256")
    if (registered === undefined)
      throw new Error("Missing registered algorithm offer.")
    expect(registered.signOptions).toBeUndefined()
    expect(
      selectAcceptSignatureRetryOptions({
        members: [registered],
        requestShape,
        tag: "erc8128-delegated"
      })
    ).toBeNull()
    expect(
      selectAcceptSignatureRetryOptions({
        members,
        requestShape,
        tag: "erc8128-delegated",
        delegateProfile: "ecdsa-p256-sha256"
      })?.label
    ).toBe(registered.label)
    expect(
      selectAcceptSignatureRetryOptions({
        members,
        requestShape,
        delegateProfile: "ed25519"
      })
    ).toBeNull()
    expect(() =>
      acceptSignatureMemberToSignOptions(registered, requestShape)
    ).toThrow(Erc8128Error)
    expect(
      acceptSignatureMemberToSignOptions(
        registered,
        requestShape,
        undefined,
        "ecdsa-p256-sha256"
      ).label
    ).toBe(registered.label)
    expect(
      parseAcceptSignatureHeader(
        header,
        requestShape,
        undefined,
        "ecdsa-p256-sha256"
      )
        .filter(({ signOptions }) => signOptions !== undefined)
        .map(({ label }) => label)
    ).toEqual([registered.label])
  })

  test("accepts empty and short verifier-issued nonce strings", () => {
    for (const nonce of ["", "x"]) {
      const [member] = parseAcceptSignatureHeader(
        `repair=("@scheme" "@authority" "@method" "@path" "@query");created;expires;tag="erc8128";nonce="${nonce}"`
      )
      expect(member?.nonce).toBe(nonce)
      expect(
        member === undefined
          ? undefined
          : acceptSignatureMemberToSignOptions(member, {
              hasBody: false,
              hasQuery: false
            }).nonce
      ).toBe(nonce)
    }

    const members = parseAcceptSignatureHeader(
      'repair=("@scheme" "@authority" "@method" "@path" "@query");created;expires;tag="erc8128";nonce=""'
    )
    expect(
      selectAcceptSignatureRetryOptions({
        attemptedOptions: [
          {
            binding: "request-bound",
            components: members[0]?.components,
            exactComponents: true,
            label: "repair",
            replay: "non-replayable"
          }
        ],
        members,
        requestShape: { hasBody: false, hasQuery: false }
      })?.nonce
    ).toBe("")
  })

  test("rejects invalid tags and delegated offers without coverage", () => {
    expect(() =>
      parseAcceptSignatureHeader(
        'request=("@authority");created;expires;tag="other"'
      )
    ).toThrow(Erc8128Error)
    expect(() =>
      parseAcceptSignatureHeader(
        'request=("@scheme" "@authority" "@method" "@path" "@query");created;expires;tag="erc8128-delegated"'
      )
    ).toThrow(Erc8128Error)
  })

  test("selects only the requested profile and skips attempted retries", () => {
    const members = parseAcceptSignatureHeader(
      buildAcceptSignatureHeader({
        allowReplayable: false,
        includeDelegated: true,
        requestBoundRequired: [
          "@scheme",
          "@authority",
          "@method",
          "@path",
          "@query"
        ]
      })
    )
    const selected = selectAcceptSignatureRetryOptions({
      members,
      requestShape: { hasBody: false, hasQuery: false },
      tag: "erc8128-delegated"
    })
    expect(selected?.label).toBe("sig2")
    expect(
      selectAcceptSignatureRetryOptions({
        attemptedOptions: selected === null ? [] : [selected],
        members,
        requestShape: { hasBody: false, hasQuery: false },
        tag: "erc8128-delegated"
      })
    ).toBeNull()
  })

  test("preserves an explicit replay preference without accepting class-bound hints", () => {
    const [member] = parseAcceptSignatureHeader(
      'read=("@scheme" "@authority" "@method" "@path" "@query");created;expires;tag="erc8128"',
      { hasBody: false, hasQuery: false },
      { replay: "replayable" }
    )
    expect(member?.signOptions).toEqual({
      binding: "request-bound",
      components: member?.components,
      exactComponents: true,
      label: "read",
      replay: "replayable"
    })
    expect(() =>
      parseAcceptSignatureHeader(
        'read=("@authority" "@method");created;expires;tag="erc8128"',
        { hasBody: false, hasQuery: false },
        { binding: "class-bound", replay: "replayable" }
      )
    ).toThrow(Erc8128Error)
  })

  test("emits final profile parameters and rejects unsupported requirements", () => {
    const header = buildAcceptSignatureHeader({
      allowReplayable: true,
      requestBoundRequired: [
        "@scheme",
        "@authority",
        "@method",
        "@path",
        "@query"
      ]
    })
    expect(header).not.toContain(";nonce")
    expect(() =>
      parseAcceptSignatureHeader(
        'request=("@scheme" "@authority" "@method" "@path" "@query");created;expires;future;tag="erc8128"'
      )
    ).toThrow(Erc8128Error)
    expect(() =>
      parseAcceptSignatureHeader(
        'request=("@scheme" "@authority" "@method" "@path" "@query");created;expires;tag="erc8128";alg="future"'
      )
    ).toThrow(Erc8128Error)
  })
})

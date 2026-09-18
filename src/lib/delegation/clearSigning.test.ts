import { describe, expect, test } from "bun:test"
import {
  formatDelegationAuthorization,
  formatDelegationAuthorizationFields,
  getDelegationClearSigningDescriptor
} from "./clearSigning"
import {
  DELEGATION_TYPE_STRING,
  DELEGATION_TYPES,
  getDelegationTypedData
} from "./delegationField"
import { p0Grant } from "./profileFixtures"
import { DELEGATION_VERIFIER_ADDRESS } from "./verifier"

describe("shared delegation clear signing", () => {
  test("previews only known fields using the same descriptor formatting", () => {
    const data = getDelegationTypedData(p0Grant)
    const preview = formatDelegationAuthorizationFields({
      validUntil: data.message.validUntil,
      maxRequestValiditySeconds: data.message.maxRequestValiditySeconds,
      permissions: []
    })
    const full = formatDelegationAuthorization(data).groups.flatMap(
      (group) => group.fields
    )
    expect(preview.flatMap((group) => group.fields)).toEqual(
      full.filter((field) =>
        ["validUntil", "maxRequestValiditySeconds"].includes(field.path)
      )
    )
    expect(preview.flatMap((group) => group.emptyFields)).toEqual([
      { path: "permissions", label: "Permissions" }
    ])
    expect(
      formatDelegationAuthorizationFields({}).flatMap((group) => [
        ...group.fields,
        ...group.emptyFields
      ])
    ).toEqual([])
  })
  test("describes every signed member exactly once without hidden authority", () => {
    const descriptor = getDelegationClearSigningDescriptor([1, 31337])
    const format = descriptor.display.formats[DELEGATION_TYPE_STRING]
    expect(
      format.fields
        .flatMap((field) =>
          "fields" in field
            ? field.fields.map((member) => member.path.replace(".[]", ""))
            : []
        )
        .sort()
    ).toEqual(DELEGATION_TYPES.Delegation.map((field) => field.name).sort())
    expect(descriptor.context.eip712.deployments).toEqual([
      { chainId: 1, address: DELEGATION_VERIFIER_ADDRESS },
      { chainId: 31337, address: DELEGATION_VERIFIER_ADDRESS }
    ])
    const members = format.fields.flatMap((entry) =>
      "fields" in entry ? [...entry.fields] : []
    )
    const paths = [...format.interpolatedIntent.matchAll(/\{([^{}]+)\}/g)].map(
      ([, path]) => path
    )
    expect(paths).toEqual([
      "delegate",
      "issuer",
      "audiences.[]",
      "validAfter",
      "validUntil",
      "remainingDelegations",
      "maxRequestValiditySeconds",
      "requireNonReplayable"
    ])
    for (const path of paths) {
      const field = members.find((member) => member.path === path)
      expect(field).toBeDefined()
      expect(field).not.toHaveProperty("visible")
    }
    expect(
      format.fields.flatMap((entry) =>
        "fields" in entry
          ? entry.fields.flatMap((field) =>
              "visible" in field && field.visible === "optional"
                ? [field.path]
                : []
            )
          : []
      )
    ).toEqual(["id", "epoch"])
    expect(JSON.stringify(descriptor)).not.toContain('"never"')
  })

  test("uses consistent naming and short labels with a shared plain-language explanation", () => {
    const descriptor = getDelegationClearSigningDescriptor([1])
    const format = descriptor.display.formats[DELEGATION_TYPE_STRING]
    expect(descriptor.metadata.owner).toBe(
      descriptor.context.eip712.domain.name
    )
    expect(format.intent).toBe("Authorize delegated access")
    expect(format.intent.length).toBeLessThanOrEqual(30)
    expect(format.fields.every(({ label }) => label.length <= 20)).toBe(true)
    const explanation = {
      label: "You are allowing",
      value:
        "The delegate to send requests on your behalf to the listed services, within the listed permissions and time limits.",
      format: "raw"
    } as const
    expect(format.fields.filter((field) => "value" in field)).toEqual([
      explanation
    ])
    expect(
      formatDelegationAuthorization(getDelegationTypedData(p0Grant))
        .introduction
    ).toEqual({
      label: explanation.label,
      value: explanation.value
    })
    expect(Object.keys(getDelegationTypedData(p0Grant).message)).not.toContain(
      "description"
    )
  })

  test("uses descriptor labels and formats, preserving all exact identifiers", () => {
    const data = getDelegationTypedData(p0Grant)
    const display = formatDelegationAuthorization(data)
    const fields = getDelegationClearSigningDescriptor([1]).display.formats[
      DELEGATION_TYPE_STRING
    ].fields
    expect(
      display.groups.flatMap((group) =>
        group.fields.map((field) => field.label)
      )
    ).toEqual(
      fields.flatMap((entry) =>
        "fields" in entry
          ? entry.fields
              .filter((field) => field.path !== "parentGrantHash")
              .map((field) => field.label)
          : []
      )
    )
    const values = Object.fromEntries(
      display.groups.flatMap((group) =>
        group.fields.map((field) => [field.path, field.value])
      )
    )
    expect(values.delegate).toBe(p0Grant.delegate)
    expect(values.validUntil).toBe("2023-11-14 23:13:20Z")
    expect(values.maxRequestValiditySeconds).toBe("00:01:00")
    expect(values.remainingDelegations).toBe("2")
    expect(values.permissions).toBe("resource:read")
    expect(values.requireNonReplayable).toBe("true")
    expect(values.id).toBe(p0Grant.id)
  })

  test("refuses mismatched context, malformed grants and invalid chains", () => {
    const data = getDelegationTypedData(p0Grant)
    expect(() =>
      formatDelegationAuthorization({
        ...data,
        domain: {
          ...data.domain,
          verifyingContract: "0x1111111111111111111111111111111111111111"
        }
      })
    ).toThrow("descriptor")
    expect(() =>
      formatDelegationAuthorization({
        ...data,
        message: { ...data.message, validUntil: 0n }
      })
    ).toThrow()
    expect(() => getDelegationClearSigningDescriptor([])).toThrow()
    expect(() =>
      formatDelegationAuthorization({
        ...data,
        message: { ...data.message, epoch: -1n }
      })
    ).toThrow()
    expect(() => getDelegationClearSigningDescriptor([NaN])).toThrow()
    expect(() =>
      formatDelegationAuthorization({
        ...data,
        message: { ...data.message, audiences: [] }
      })
    ).toThrow()
  })

  test("interpolates identities, services, dates and limits while retaining every permission in the fields", () => {
    const display = formatDelegationAuthorization(
      getDelegationTypedData({
        ...p0Grant,
        audiences: ["https://api.example", "https://backup.example"],
        permissions: ["resource:read", "resource:write"],
        requiredComponents: []
      })
    )
    expect(display.interpolatedIntent).toBe(
      `Allow ${p0Grant.delegate} to act on behalf of ${p0Grant.issuer} at https://api.example and https://backup.example, with the listed permissions, from 2023-11-14 21:56:40Z until 2023-11-14 23:13:20Z. Allow up to 2 further levels of delegation. Each request may remain valid for 00:01:00. This grant requires single-use requests: true. Additional signed request requirements and any parent authorization still apply.`
    )
    expect(
      display.groups
        .flatMap((group) => group.fields)
        .filter(({ path }) => path === "permissions")
        .map(({ value }) => value)
    ).toEqual(["resource:read", "resource:write"])
  })

  test("preserves zero depth and a false replay requirement without overriding parent limits", () => {
    const display = formatDelegationAuthorization(
      getDelegationTypedData({
        ...p0Grant,
        delegate: "eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69",
        delegateProfile: "erc8128-eoa",
        parentGrantHash: `0x${"ab".repeat(32)}`,
        remainingDelegations: 0,
        requireNonReplayable: false
      })
    )
    expect(display.interpolatedIntent).toStartWith(
      "Allow eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69 to act on behalf of "
    )
    expect(display.interpolatedIntent).toContain(
      "Allow up to 0 further levels of delegation."
    )
    expect(display.interpolatedIntent).toContain(
      "This grant requires single-use requests: false."
    )
    expect(display.interpolatedIntent).toEndWith(
      "any parent authorization still apply."
    )
    expect(display.groups.flatMap((group) => group.fields)).toContainEqual({
      path: "parentGrantHash",
      label: "Parent grant hash",
      value: `0x${"ab".repeat(32)}`
    })
  })

  test("keeps every array entry and exposes empty sets for explicit local disclosure", () => {
    const display = formatDelegationAuthorization(
      getDelegationTypedData({
        ...p0Grant,
        audiences: ["https://api.example", "https://backup.example"],
        permissions: [],
        requiredComponents: []
      })
    )
    expect(
      display.groups
        .flatMap((group) => group.fields)
        .filter(({ path }) => path === "audiences")
        .map(({ value }) => value)
    ).toEqual(["https://api.example", "https://backup.example"])
    expect(
      display.groups.flatMap((group) =>
        group.emptyFields.map(({ path }) => path)
      )
    ).toEqual(["permissions", "requiredComponents"])
    expect(
      display.groups
        .flatMap((group) => group.fields)
        .some(({ path }) => path === "permissions")
    ).toBe(false)
    expect(display.interpolatedIntent).toContain(
      "at https://api.example and https://backup.example"
    )
    expect(display.interpolatedIntent).toContain("with the listed permissions")
    expect(display.interpolatedIntent).toContain("until 2023-11-14 23:13:20Z")
    expect(display.intent).toBe("Authorize delegated access")
    expect(display.introduction.value).toContain(
      "within the listed permissions"
    )
  })

  test("groups constraints without hiding optional identifiers, and suppresses only a zero parent", () => {
    const root = formatDelegationAuthorization(getDelegationTypedData(p0Grant))
    expect(root.groups.map(({ id, label }) => ({ id, label }))).toEqual([
      { id: "access", label: "Access" },
      { id: "duration", label: "Duration and sharing" },
      { id: "security", label: "Request security" },
      { id: "components", label: "Signed request parts" },
      { id: "technical", label: "Technical details" }
    ])
    expect(
      root.groups.flatMap((group) => group.fields).map(({ path }) => path)
    ).not.toContain("parentGrantHash")
    const parentGrantHash = `0x${"ab".repeat(32)}` as const
    const child = formatDelegationAuthorization(
      getDelegationTypedData({ ...p0Grant, parentGrantHash })
    )
    expect(child.groups.find(({ id }) => id === "technical")?.fields).toEqual([
      { path: "id", label: "Authorization ID", value: p0Grant.id },
      {
        path: "epoch",
        label: "Revocation version",
        value: String(p0Grant.epoch)
      },
      {
        path: "parentGrantHash",
        label: "Parent grant hash",
        value: parentGrantHash
      }
    ])
    expect(
      root.groups
        .flatMap((group) => group.fields)
        .every(({ label }) => label.length <= 20)
    ).toBe(true)
    const emptyComponents = formatDelegationAuthorization(
      getDelegationTypedData({ ...p0Grant, requiredComponents: [] })
    )
    expect(
      emptyComponents.groups
        .find(({ id }) => id === "security")
        ?.fields.map(({ path }) => path)
    ).toEqual([
      "maxRequestValiditySeconds",
      "requireNonReplayable",
      "delegateProfile"
    ])
  })
})

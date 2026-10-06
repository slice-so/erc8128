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

const api = "https://api.example"
const backup = "https://backup.example"

/** ERC-7730 leaf paths the descriptor displays. */
const descriptorLeafPaths = (
  format: ReturnType<
    typeof getDelegationClearSigningDescriptor
  >["display"]["formats"][typeof DELEGATION_TYPE_STRING]
) =>
  format.fields.flatMap((entry): string[] =>
    "fields" in entry ? entry.fields.map((member) => member.path) : []
  )

/** The signed member a signing screen can't show, disclosed by a notice. */
const undisplayedPermissions = "audiencePermissions.[].permissions.[]"

/** Every signed leaf of the EIP-712 type, as an ERC-7730 path. */
const typedLeafPaths = (type: keyof typeof DELEGATION_TYPES): string[] =>
  DELEGATION_TYPES[type].flatMap(({ name, type: fieldType }) => {
    const array = fieldType.endsWith("[]")
    const base = fieldType.replace(/\[\]$/, "")
    const path = array ? `${name}.[]` : name
    return base in DELEGATION_TYPES
      ? typedLeafPaths(base as keyof typeof DELEGATION_TYPES).map(
          (child) => `${path}.${child}`
        )
      : [path]
  })

describe("shared delegation clear signing", () => {
  test("previews only known fields using the same descriptor formatting", () => {
    const data = getDelegationTypedData({ grant: p0Grant })
    const preview = formatDelegationAuthorizationFields({
      validUntil: data.message.validUntil,
      maxRequestValiditySeconds: data.message.maxRequestValiditySeconds,
      audiencePermissions: [{ audience: api, permissions: [] }]
    })
    const full = formatDelegationAuthorization(data).groups.flatMap(
      (group) => group.fields
    )
    const scalars = ["validUntil", "maxRequestValiditySeconds"]
    expect(
      preview
        .flatMap((group) => group.fields)
        .filter((field) => scalars.includes(field.path))
    ).toEqual(full.filter((field) => scalars.includes(field.path)))
    expect(preview.flatMap((group) => group.fields)).toContainEqual({
      path: "audiencePermissions.[0].audience",
      label: "Service",
      value: api
    })
    expect(
      preview.flatMap((group) => [...group.fields, ...group.emptyFields])
    ).not.toContainEqual(
      expect.objectContaining({
        path: expect.stringContaining(".permissions")
      })
    )
    expect(
      formatDelegationAuthorizationFields({}).flatMap((group) => [
        ...group.fields,
        ...group.emptyFields
      ])
    ).toEqual([])
  })

  test("describes every signed member exactly once, disclosing the undisplayed permissions", () => {
    const descriptor = getDelegationClearSigningDescriptor([1, 31337])
    const format = descriptor.display.formats[DELEGATION_TYPE_STRING]
    const leaves = descriptorLeafPaths(format)
    expect([...leaves].sort()).toEqual(
      typedLeafPaths("Delegation")
        .filter((path) => path !== undisplayedPermissions)
        .sort()
    )
    expect(leaves).toContain("audiencePermissions.[].audience")
    // The notice sits right after the services it qualifies.
    expect(format.fields.map((entry) => entry.label)).toEqual([
      "You are allowing",
      "Access",
      "Allowed services",
      "Permission details",
      "Duration and sharing",
      "Request security",
      "Signed request parts",
      "Technical details"
    ])
    expect(format.interpolatedIntent).toContain(
      "with permission details not displayed on this screen"
    )
    expect(descriptor.context.eip712.deployments).toEqual([
      { chainId: 1, address: DELEGATION_VERIFIER_ADDRESS },
      { chainId: 31337, address: DELEGATION_VERIFIER_ADDRESS }
    ])
    const members = format.fields.flatMap(
      (entry): readonly { path: string; visible?: unknown }[] =>
        "fields" in entry ? entry.fields : []
    )
    const paths = [...format.interpolatedIntent.matchAll(/\{([^{}]+)\}/g)].map(
      ([, path]) => path
    )
    expect(paths).toEqual([
      "delegate",
      "issuer",
      "audiencePermissions.[].audience",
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
      members.flatMap((field) =>
        "visible" in field && field.visible === "optional" ? [field.path] : []
      )
    ).toEqual(["id", "epoch"])
    expect(JSON.stringify(descriptor)).not.toContain('"never"')
  })

  test("uses consistent naming and short labels with shared plain-language notices", () => {
    const descriptor = getDelegationClearSigningDescriptor([1])
    const format = descriptor.display.formats[DELEGATION_TYPE_STRING]
    expect(descriptor.metadata.owner).toBe(
      descriptor.context.eip712.domain.name
    )
    expect(format.intent).toBe("Authorize delegated access")
    expect(format.intent.length).toBeLessThanOrEqual(30)
    expect(format.fields.every(({ label }) => label.length <= 20)).toBe(true)
    const notices = format.fields.filter((field) => "value" in field)
    expect(notices).toEqual([
      {
        label: "You are allowing",
        value:
          "The delegate to send requests on your behalf to the listed services within the time limits. Permission details are not displayed on this screen.",
        format: "raw"
      },
      {
        label: "Permission details",
        value:
          "This signing screen does not display the permissions granted for each service.",
        format: "raw"
      }
    ])
    const display = formatDelegationAuthorization(
      getDelegationTypedData({ grant: p0Grant })
    )
    expect(
      [display.introduction, display.permissionDetails].map(
        ({ label, value }) => `${label}: ${value}`
      )
    ).toEqual(notices.map(({ label, value }) => `${label}: ${value}`))
    expect(
      Object.keys(getDelegationTypedData({ grant: p0Grant }).message)
    ).not.toContain("description")
  })

  test("uses descriptor labels and formats, preserving all exact identifiers", () => {
    const data = getDelegationTypedData({ grant: p0Grant })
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
    expect(values["audiencePermissions.[0].audience"]).toBe(api)
    expect(Object.keys(values)).not.toContain(
      "audiencePermissions.[0].permissions"
    )
    expect(values.requireNonReplayable).toBe("true")
    expect(values.id).toBe(p0Grant.id)
  })

  test("refuses mismatched context, malformed grants and invalid chains", () => {
    const data = getDelegationTypedData({ grant: p0Grant })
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
        types: {
          ...data.types,
          AudiencePermission: [
            { name: "permissions", type: "string[]" },
            { name: "audience", type: "string" }
          ]
        }
      } as unknown as typeof data)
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
        message: { ...data.message, audiencePermissions: [] }
      })
    ).toThrow()
    expect(() =>
      formatDelegationAuthorization({
        ...data,
        message: {
          ...data.message,
          audiencePermissions: [
            { audience: api, permissions: [] },
            { audience: api, permissions: ["resource:read"] }
          ]
        }
      })
    ).toThrow()
  })

  test("interpolates identities, services, dates and limits, listing services without their permissions", () => {
    const display = formatDelegationAuthorization(
      getDelegationTypedData({
        grant: {
          ...p0Grant,
          audiencePermissions: [
            { audience: api, permissions: ["resource:read", "resource:write"] },
            { audience: backup, permissions: ["resource:read"] }
          ],
          requiredComponents: []
        }
      })
    )
    expect(display.interpolatedIntent).toBe(
      `Allow ${p0Grant.delegate} to act on behalf of ${p0Grant.issuer} at https://api.example and https://backup.example, with permission details not displayed on this screen, from 2023-11-14 21:56:40Z until 2023-11-14 23:13:20Z. Allow up to 2 further levels of delegation. Each request may remain valid for 00:01:00. This grant requires single-use requests: true. Additional signed request requirements and any parent authorization still apply.`
    )
    expect(
      display.groups
        .find(({ id }) => id === "services")
        ?.fields.map(({ path, label, value }) => [path, label, value])
    ).toEqual([
      ["audiencePermissions.[0].audience", "Service", api],
      ["audiencePermissions.[1].audience", "Service", backup]
    ])
  })

  test("preserves zero depth and a false replay requirement without overriding parent limits", () => {
    const display = formatDelegationAuthorization(
      getDelegationTypedData({
        grant: {
          ...p0Grant,
          delegate: "eip155:1:0x6813eb9362372eef6200f3b1dbc3f819671cba69",
          delegateProfile: "erc8128-eoa",
          parentGrantHash: `0x${"ab".repeat(32)}`,
          remainingDelegations: 0,
          requireNonReplayable: false
        }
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

  test("keeps every Audience, including sign-in only ones", () => {
    const display = formatDelegationAuthorization(
      getDelegationTypedData({
        grant: {
          ...p0Grant,
          audiencePermissions: [
            { audience: api, permissions: [] },
            { audience: backup, permissions: [] }
          ],
          requiredComponents: []
        }
      })
    )
    const services = display.groups.find(({ id }) => id === "services")
    expect(services?.fields.map(({ value }) => value)).toEqual([api, backup])
    expect(
      display.groups.flatMap((group) =>
        group.emptyFields.map(({ path }) => path)
      )
    ).toEqual(["requiredComponents"])
    expect(display.interpolatedIntent).toContain(
      "at https://api.example and https://backup.example"
    )
    expect(display.interpolatedIntent).toContain("until 2023-11-14 23:13:20Z")
    expect(display.intent).toBe("Authorize delegated access")
  })

  test("groups constraints without hiding optional identifiers, and suppresses only a zero parent", () => {
    const root = formatDelegationAuthorization(
      getDelegationTypedData({ grant: p0Grant })
    )
    expect(root.groups.map(({ id, label }) => ({ id, label }))).toEqual([
      { id: "access", label: "Access" },
      { id: "services", label: "Allowed services" },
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
      getDelegationTypedData({ grant: { ...p0Grant, parentGrantHash } })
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
      getDelegationTypedData({
        grant: { ...p0Grant, requiredComponents: [] }
      })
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

import { describe, expect, test } from "bun:test"
import {
  parseAcceptSignatureHeader,
  selectAcceptSignatureRetryOptions
} from "./acceptSignature"
import {
  formatErc8128ChallengeForPolicy,
  formatErc8128ChallengeValue,
  parseErc8128Challenge
} from "./challenge"

describe("ERC-8128 authority challenges", () => {
  test("round trips route authority and recovery parameters", () => {
    const value = formatErc8128ChallengeForPolicy("insufficient_scope", {
      authority: {
        audience: "https://merchant.example",
        maxGrantValiditySec: 3_600,
        scopes: ["orders:create"]
      },
      delegation: { verifyStatuses: async () => [] },
      maxDelegationDepth: 2,
      maxValiditySec: 3_600,
      supportedChains: [8453, 1]
    })

    expect(parseErc8128Challenge(value)).toEqual({
      audience: "https://merchant.example",
      error: "insufficient_scope",
      maxDepth: 2,
      maxGrantValiditySeconds: 3_600,
      scopes: ["orders:create"],
      supportedChains: [8453, 1]
    })
  })

  test("ignores the removed account parameter", () => {
    expect(
      parseErc8128Challenge('ERC8128 error="bad_signature", account="eoa-only"')
    ).toEqual({ error: "bad_signature" })
  })

  test("formats independent ERC-8395 authority constraints", () => {
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("insufficient_scope", {
          authority: { scopes: ["orders:create"] }
        })
      )
    ).toMatchObject({ scopes: ["orders:create"] })
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("audience_mismatch", {
          authority: { audience: "https://merchant.example" }
        })
      )
    ).toMatchObject({ audience: "https://merchant.example" })
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("grant_validity_too_long", {
          authority: { maxGrantValiditySec: 3_600 }
        })
      )
    ).toMatchObject({ maxGrantValiditySeconds: 3_600 })
  })

  test("states the request validity maximum as ERC-8128 max_validity_sec", () => {
    const value = formatErc8128ChallengeForPolicy(
      "request_validity_too_long",
      { authority: { maxGrantValiditySec: 3_600 } },
      { maxValiditySec: 60 }
    )
    expect(value).toContain('max_validity_sec="60"')
    expect(value).toContain('max_grant_validity_sec="3600"')
    expect(parseErc8128Challenge(value)).toMatchObject({
      error: "request_validity_too_long",
      maxGrantValiditySeconds: 3_600,
      maxValiditySeconds: 60
    })
    // Only with the failure it explains.
    expect(
      formatErc8128ChallengeForPolicy(
        "bad_signature",
        {},
        { maxValiditySec: 60 }
      )
    ).toBe('ERC8128 error="bad_signature"')
    // It is an ERC-8128 parameter: an invalid or repeated one rejects the challenge.
    for (const invalid of ['"0"', '"01"', "60", '"1.5"']) {
      expect(
        parseErc8128Challenge(
          `ERC8128 error="request_validity_too_long", max_validity_sec=${invalid}`
        )
      ).toBeNull()
    }
    expect(
      parseErc8128Challenge(
        'ERC8128 max_validity_sec="60", max_validity_sec="60"'
      )
    ).toBeNull()
    // It leaves ERC-8395 authority metadata as it is.
    expect(
      parseErc8128Challenge(
        'ERC8128 error="insufficient_scope", scope="orders:create", max_validity_sec="60"'
      )
    ).toEqual({
      error: "insufficient_scope",
      maxValiditySeconds: 60,
      scopes: ["orders:create"]
    })
  })

  test("rejects unknown errors and malformed numeric parameters", () => {
    expect(parseErc8128Challenge('ERC8128 error="made_up"')).toBeNull()
    expect(
      parseErc8128Challenge(
        'ERC8128 error="signature_missing", max_depth="zero"'
      )
    ).toEqual({ error: "signature_missing" })
    expect(
      parseErc8128Challenge(
        'erc8128 ERROR="bad_signature", future-param="ignored"'
      )
    ).toEqual({ error: "bad_signature" })
  })

  test("advertises depth only when delegated verification is enabled", () => {
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {
          delegation: { verifyStatuses: async () => [] }
        })
      )
    ).toMatchObject({ maxDepth: 4 })
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {
          disableDelegatedSignatures: true
        })
      )
    ).not.toHaveProperty("maxDepth")
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {})
      )
    ).not.toHaveProperty("maxDepth")
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("signature_missing", {
          maxDelegationDepth: 2
        })
      )
    ).toMatchObject({ maxDepth: 2 })
  })

  test("advertises the tighter deployment and route depth", () => {
    expect(
      parseErc8128Challenge(
        formatErc8128ChallengeForPolicy("delegation_chain_too_long", {
          authority: {
            audience: "https://merchant.example",
            scopes: ["orders:create"]
          },
          delegation: {
            maxChainDepth: 4,
            verifyStatuses: async () => []
          },
          maxDelegationDepth: 2
        })
      )
    ).toMatchObject({ maxDepth: 2 })
  })
})

// ERC-8395 test-vectors.md, "Authority metadata vectors".
describe("ERC-8395 authority metadata vectors", () => {
  const parameters = {
    error: '"insufficient_scope"',
    scope: '"orders:create resource:read"',
    audience: '"https://merchant.example"',
    max_grant_validity_sec: '"3600"',
    max_depth: '"2"',
    future: '"ignored"'
  }
  const challenge = (changes: Record<string, string | string[]> = {}) =>
    `ERC8128 ${Object.entries({ ...parameters, ...changes })
      .flatMap(([name, values]) =>
        (Array.isArray(values) ? values : [values]).map(
          (value) => `${name}=${value}`
        )
      )
      .join(", ")}`
  const authority = {
    audience: "https://merchant.example",
    maxDepth: 2,
    maxGrantValiditySeconds: 3_600,
    scopes: ["orders:create", "resource:read"]
  }
  const withoutAuthority = { error: "insufficient_scope" } as const
  const acceptSignature =
    'delegated=("@scheme" "@authority" "@method" "@path" "@query" "content-digest" "content-type" "erc-8128-delegation";sf);keyid;created;expires;tag="erc8128-delegated";nonce'

  test("accepts the valid challenge and ignores the unknown parameter", () => {
    expect(parseErc8128Challenge(challenge())).toEqual({
      ...withoutAuthority,
      ...authority
    })
    const [delegated] = parseAcceptSignatureHeader(acceptSignature)
    expect(delegated?.tag).toBe("erc8128-delegated")
    expect(delegated?.alg).toBeUndefined()
  })

  test("ignores all authority metadata for invalid scopes", () => {
    for (const scope of [
      '""',
      `"${Array.from({ length: 33 }, (_, index) => `scope${index}`).join(" ")}"`,
      `"a${"b".repeat(256)}"`,
      '"orders:create  resource:read"',
      '" orders:create"',
      '"orders:create "',
      '"orders:create,resource:read"',
      '"orders:create\tresource:read"',
      '"9lives"',
      '"orders(create)"',
      // Distinct values only: a repeated token invalidates the parameter.
      '"orders:create orders:create"'
    ]) {
      expect(parseErc8128Challenge(challenge({ scope }))).toEqual(
        withoutAuthority
      )
    }
    expect(
      parseErc8128Challenge(
        challenge({
          scope: `"${Array.from({ length: 32 }, (_, index) => `scope${index}`).join(" ")}"`
        })
      )?.scopes
    ).toHaveLength(32)
    expect(
      parseErc8128Challenge(challenge({ scope: `"a${"b".repeat(255)}"` }))
        ?.scopes
    ).toEqual([`a${"b".repeat(255)}`])
  })

  test("ignores all authority metadata for a non-canonical audience", () => {
    for (const audience of [
      "http://merchant.example",
      "https://merchant.example/",
      "https://*.merchant.example",
      "https://merchant.example:443",
      "https://Merchant.example",
      "https://bücher.example",
      "https://merchant.example.",
      "https://user@merchant.example",
      "https://merchant.example?query",
      "https://merchant.example#fragment",
      "http://localhost:3000"
    ]) {
      expect(
        parseErc8128Challenge(challenge({ audience: `"${audience}"` }))
      ).toEqual(withoutAuthority)
    }
    for (const audience of [
      "https://xn--bcher-kva.example",
      "https://merchant.example:8443"
    ]) {
      expect(
        parseErc8128Challenge(challenge({ audience: `"${audience}"` }))
          ?.audience
      ).toBe(audience)
    }
  })

  test("ignores all authority metadata for malformed integers", () => {
    for (const name of ["max_grant_validity_sec", "max_depth"] as const) {
      for (const value of [
        '"0"',
        '"01"',
        '"-1"',
        '"+1"',
        '"1.0"',
        '"9007199254740992"',
        "2",
        '"2'
      ]) {
        expect(parseErc8128Challenge(challenge({ [name]: value }))).toEqual(
          withoutAuthority
        )
      }
      expect(
        parseErc8128Challenge(challenge({ [name]: '"9007199254740991"' }))
      ).toMatchObject({
        [name === "max_depth" ? "maxDepth" : "maxGrantValiditySeconds"]:
          9_007_199_254_740_991
      })
    }
  })

  test("ignores all authority metadata when a recognized parameter repeats", () => {
    for (const name of [
      "scope",
      "audience",
      "max_grant_validity_sec",
      "max_depth"
    ] as const) {
      expect(
        parseErc8128Challenge(
          challenge({ [name]: [parameters[name], parameters[name]] })
        )
      ).toEqual(withoutAuthority)
    }
    // Recognition is case-insensitive.
    expect(parseErc8128Challenge(`${challenge()}, MAX_DEPTH="3"`)).toEqual(
      withoutAuthority
    )
  })

  test("ignores only an unrecognized parameter", () => {
    for (const future of ['"ignored"', "token", '"a\\b"', "x=y"]) {
      expect(parseErc8128Challenge(challenge({ future }))).toEqual({
        ...withoutAuthority,
        ...authority
      })
    }
  })

  test("keeps ERC-8128 parameters when only authority metadata is invalid", () => {
    expect(
      parseErc8128Challenge(
        'ERC8128 error="unsupported_chain", chains="eip155:1 eip155:8453", max_depth=2'
      )
    ).toEqual({ error: "unsupported_chain", supportedChains: [1, 8453] })
    expect(
      parseErc8128Challenge(
        'ERC8128 error="bad_signature", chains="eip155:1", scope="unterminated'
      )
    ).toEqual({ error: "bad_signature", supportedChains: [1] })
    // An invalid ERC-8128 parameter still rejects the challenge.
    expect(parseErc8128Challenge("ERC8128 error=bad_signature")).toBeNull()
    expect(
      parseErc8128Challenge('ERC8128 error="bad_signature", chains=eip155')
    ).toBeNull()
    // A following challenge ends the ERC8128 auth-params.
    expect(
      parseErc8128Challenge(
        'ERC8128 error="bad_signature", max_depth="2", Bearer realm="api"'
      )
    ).toEqual({ error: "bad_signature", maxDepth: 2 })
  })

  test("advertises a registered algorithm without reusing a grant for another profile", () => {
    const members = parseAcceptSignatureHeader(
      [
        acceptSignature.replace(";nonce", ';nonce;alg="ecdsa-p256-sha256"'),
        acceptSignature
          .replace("delegated=", "ed=")
          .replace(";nonce", ';nonce;alg="ed25519"')
      ].join(", ")
    )
    expect(members.map(({ alg }) => alg)).toEqual([
      "ecdsa-p256-sha256",
      "ed25519"
    ])
    const requestShape = { hasBody: true, hasQuery: true }
    expect(
      selectAcceptSignatureRetryOptions({
        delegateProfile: "ecdsa-p256-sha256",
        members,
        requestShape,
        tag: "erc8128-delegated"
      })?.label
    ).toBe("delegated")
    for (const delegateProfile of ["erc8128-eoa", "erc8128"]) {
      expect(
        selectAcceptSignatureRetryOptions({
          delegateProfile,
          members,
          requestShape,
          tag: "erc8128-delegated"
        })
      ).toBeNull()
    }
  })

  test("does not infer runtime delegated support from max_depth alone", () => {
    expect(parseErc8128Challenge(challenge())?.maxDepth).toBe(2)
    const directOnly = parseAcceptSignatureHeader(
      'direct=("@scheme" "@authority" "@method" "@path" "@query");keyid;created;expires;tag="erc8128";nonce'
    )
    expect(
      selectAcceptSignatureRetryOptions({
        members: directOnly,
        requestShape: { hasBody: false, hasQuery: true },
        tag: "erc8128-delegated"
      })
    ).toBeNull()
  })

  test("formats only spec-conformant authority metadata", () => {
    expect(() =>
      formatErc8128ChallengeValue({
        scopes: Array.from({ length: 33 }, (_, index) => `scope${index}`)
      })
    ).toThrow("scopes")
    for (const audience of [
      "https://*.merchant.example",
      "https://merchant.example:443",
      "http://localhost:3000"
    ]) {
      expect(() => formatErc8128ChallengeValue({ audience })).toThrow(
        "audience"
      )
    }
  })
})

describe("ERC8128 challenges in a challenge list", () => {
  test("finds the ERC8128 challenge after another challenge", () => {
    expect(
      parseErc8128Challenge(
        'Bearer realm="api", error="invalid_token", ERC8128 error="nonce_required", scope="orders:read"'
      )
    ).toEqual({ error: "nonce_required", scopes: ["orders:read"] })
    expect(
      parseErc8128Challenge('Basic realm="x",erc8128 error="bad_signature"')
    ).toEqual({ error: "bad_signature" })
  })

  test("stops at the challenge that follows it", () => {
    expect(
      parseErc8128Challenge(
        'ERC8128 error="nonce_required", Bearer realm="api"'
      )
    ).toEqual({ error: "nonce_required" })
    expect(
      parseErc8128Challenge('ERC8128, Bearer error="invalid_token"')
    ).toEqual({})
  })

  test("is not fooled by an auth-param or a quoted string", () => {
    expect(
      parseErc8128Challenge('Bearer realm="api", erc8128="nonce_required"')
    ).toBeNull()
    expect(
      parseErc8128Challenge('Bearer error_description="use, ERC8128 instead"')
    ).toBeNull()
    expect(parseErc8128Challenge("Bearer ERC8128")).toBeNull()
    expect(parseErc8128Challenge("ERC8128x")).toBeNull()
  })
})

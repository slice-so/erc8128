import { describe, expect, test } from "bun:test"
import { parseSignatureInputHeader } from "./lib/engine/createSignatureInput"
import { createSignerClient } from "./signerClient"

const signer = {
  address: "0x1111111111111111111111111111111111111111" as const,
  chainId: 8453,
  signMessage: async () => `0x${"11".repeat(65)}` as `0x${string}`
}

describe("createSignerClient sign options", () => {
  test("treats accountMode as a sign option in the two-argument form", async () => {
    const request = await createSignerClient(signer).signRequest(
      "https://api.example/orders",
      { accountMode: "eoa" }
    )
    expect(request.headers.get("signature-input")).toEndWith(';mode="eoa"')
  })

  test("signs mode from the signer's accountMode", async () => {
    const request = await createSignerClient({
      ...signer,
      accountMode: "eoa"
    }).signRequest("https://api.example/orders")
    expect(request.headers.get("signature-input")).toEndWith(';mode="eoa"')
  })
})

describe("createSignerClient authorization constraints", () => {
  const signatureParams = (request: Request) =>
    parseSignatureInputHeader(request.headers.get("signature-input") ?? "")[0]
      ?.params
  const coveredComponentNames = (request: Request) =>
    parseSignatureInputHeader(
      request.headers.get("signature-input") ?? ""
    )[0]?.components.map(({ name }) => name) ?? []
  test("clamps an explicit expiry to the resolved validity cap", async () => {
    const created = 1_700_000_000
    const client = createSignerClient(signer, {
      authorizationPolicy: {
        binding: "request-bound",
        components: [],
        preferReplayable: false,
        ttlSeconds: 120
      },
      serverConfigs: {
        "https://api.example": {
          max_validity_sec: 40
        }
      }
    })
    const request = await client.signRequest("https://api.example/accounts", {
      created,
      expires: created + 3_600,
      ttlSeconds: 90
    })

    expect(request.headers.get("signature-input")).toContain(
      `;created=${created};expires=${created + 40};`
    )
  })

  test("preserves an explicit expiry that is shorter than every cap", async () => {
    const created = 1_700_000_000
    const client = createSignerClient(signer, {
      authorizationPolicy: {
        binding: "request-bound",
        components: [],
        preferReplayable: false,
        ttlSeconds: 120
      }
    })
    const request = await client.signRequest("https://api.example/accounts", {
      created,
      expires: created + 15
    })

    expect(request.headers.get("signature-input")).toContain(
      `;created=${created};expires=${created + 15};`
    )
  })

  test("preserves explicit expiry without an external validity ceiling", async () => {
    const created = 1_700_000_000
    const client = createSignerClient(signer)
    const request = await client.signRequest("https://api.example/accounts", {
      created,
      expires: created + 300
    })

    expect(signatureParams(request)?.expires).toBe(created + 300)
  })

  test("clamps explicit expiry only to discovered route limits", async () => {
    const created = 1_700_000_000
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": { max_validity_sec: 40 }
      }
    })
    const request = await client.signRequest("https://api.example/accounts", {
      created,
      expires: created + 300
    })

    expect(signatureParams(request)?.expires).toBe(created + 40)
  })

  test("normalizes configured origins before applying route policy", async () => {
    const client = createSignerClient(signer, {
      preferReplayable: true,
      serverConfigs: {
        "https://API.example:443/": {
          max_validity_sec: 60,
          route_policies: { default: { replay: "non-replayable" } }
        }
      }
    })

    const request = await client.signRequest("https://api.example/resource")
    expect(signatureParams(request)?.nonce).toBeDefined()
  })

  test("clamps default signing to the authorization expiry", async () => {
    const created = 1_700_000_000
    const client = createSignerClient(signer, {
      authorizationExpiresAt: created + 30,
      ttlSeconds: 120
    })

    const request = await client.signRequest("https://api.example/resource", {
      created,
      expires: created + 300
    })
    expect(signatureParams(request)?.expires).toBe(created + 30)
  })

  test("route recompute overrides a requested automatic digest", async () => {
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": {
          max_validity_sec: 60,
          route_policies: {
            "/resource": { content_digest: "required" }
          }
        }
      }
    })
    const request = await client.signRequest(
      "https://api.example/resource",
      {
        method: "POST",
        headers: { "content-digest": "sha-256=:AAAA:" },
        body: "updated"
      },
      { contentDigest: "auto", components: ["content-digest"] }
    )

    expect(request.headers.get("content-digest")).not.toBe("sha-256=:AAAA:")
  })

  test("translates a route digest requirement into computed coverage", async () => {
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": {
          max_validity_sec: 60,
          route_policies: {
            "/resource": { content_digest: "required" }
          }
        }
      }
    })
    const request = await client.signRequest("https://api.example/resource", {
      method: "POST",
      body: "hello"
    })

    expect(request.headers.has("content-digest")).toBe(true)
    expect(coveredComponentNames(request)).toContain("content-digest")
  })

  test("covers configured headers when they are present", async () => {
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": {
          max_validity_sec: 60,
          route_policies: {
            "/resource": { required_components: ["x-tenant"] }
          }
        }
      }
    })
    const request = await client.signRequest("https://api.example/resource", {
      headers: { "x-tenant": "acme" }
    })

    expect(coveredComponentNames(request)).toContain("x-tenant")
  })

  test("covers discovered conditional headers only when present", async () => {
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": {
          route_policies: {
            "/resource": {
              required_components_when_present: ["x-present", "x-absent"]
            }
          }
        }
      }
    })
    const request = await client.signRequest("https://api.example/resource", {
      headers: { "x-present": "yes" }
    })

    expect(coveredComponentNames(request)).toContain("x-present")
    expect(coveredComponentNames(request)).not.toContain("x-absent")
  })

  test("matches the normalized Request method without additional case folding", async () => {
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": {
          route_policies: {
            "/resource": [
              { methods: ["get"], required_components: ["x-lower"] },
              { methods: ["GET"], required_components: ["x-upper"] }
            ]
          }
        }
      }
    })
    const request = await client.signRequest("https://api.example/resource", {
      headers: { "x-lower": "yes", "x-upper": "no" },
      method: "get"
    })

    expect(coveredComponentNames(request)).not.toContain("x-lower")
    expect(coveredComponentNames(request)).toContain("x-upper")
  })

  test("signs only the original route before delegating redirects", async () => {
    const observed: Request[] = []
    let signatures = 0
    const fetchImpl: typeof fetch = Object.assign(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const request =
          input instanceof Request ? input : new Request(input, init)
        observed.push(request.clone())
        return new Response(null, {
          status: 303,
          headers: { location: "/admin/transfer" }
        })
      },
      { preconnect: () => {} }
    )
    const client = createSignerClient(
      {
        ...signer,
        signMessage: async () => {
          signatures += 1
          return signer.signMessage()
        }
      },
      {
        preferReplayable: true,
        fetch: fetchImpl,
        serverConfigs: {
          "https://api.example": {
            max_validity_sec: 60,
            route_policies: {
              "/login": { replay: "either" },
              "/admin/*": { replay: "non-replayable" }
            }
          }
        }
      }
    )

    const response = await client.fetch("https://api.example/login", {
      method: "POST"
    })

    expect(response.status).toBe(303)
    expect(signatures).toBe(1)
    expect(observed).toHaveLength(1)
    expect(signatureParams(observed[0] as Request)?.nonce).toBeUndefined()
    expect(observed[0]?.method).toBe("POST")
    expect(observed[0]?.redirect).toBe("follow")
  })
})

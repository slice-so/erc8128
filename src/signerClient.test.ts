import { afterEach, describe, expect, setSystemTime, test } from "bun:test"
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
          route_policies: { default: {} }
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
              "/login": { nonce: "optional" },
              "/admin/*": {}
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

const paramsOf = (request: Request) =>
  parseSignatureInputHeader(request.headers.get("signature-input") ?? "")[0]
    ?.params
const windowOf = (request: Request) => {
  const params = paramsOf(request)
  return (params?.expires ?? 0) - (params?.created ?? 0)
}
const allowedEverywhere = {
  "https://api.example": {
    route_policies: { default: { nonce: "optional" } }
  }
} as const

describe("createSignerClient replayable option", () => {
  test("per-call replayable: false signs with a nonce under an allowed preference", async () => {
    const client = createSignerClient(signer, {
      preferReplayable: true,
      serverConfigs: allowedEverywhere
    })
    expect(
      paramsOf(await client.signRequest("https://api.example/orders"))?.nonce
    ).toBeUndefined()
    expect(
      paramsOf(
        await client.signRequest("https://api.example/orders", {
          replayable: false
        })
      )?.nonce
    ).toBeDefined()
  })

  test("signs without a nonce where the document takes Replayable signatures only, unless one is asked for", async () => {
    const client = createSignerClient(signer, {
      serverConfigs: {
        "https://api.example": {
          route_policies: {
            "/feed": { nonce: "unsupported" },
            default: { nonce: "required" }
          }
        }
      }
    })
    const feed = await client.signRequest("https://api.example/feed")
    expect(paramsOf(feed)?.nonce).toBeUndefined()
    expect(windowOf(feed)).toBe(60)
    expect(
      paramsOf(await client.signRequest("https://api.example/orders"))?.nonce
    ).toBeDefined()
    // The signer's explicit choice of single use stands; the route refuses it.
    expect(
      paramsOf(
        await client.signRequest("https://api.example/feed", {
          replayable: false
        })
      )?.nonce
    ).toBeDefined()
  })

  test("replayable: true is nonce-less unless the document requires a nonce", async () => {
    const client = createSignerClient(signer)
    expect(
      paramsOf(
        await client.signRequest("https://api.example/orders", {
          replayable: true
        })
      )?.nonce
    ).toBeUndefined()
    client.setServerConfig("https://api.example", {
      route_policies: {
        "/orders": {},
        default: { nonce: "optional" }
      }
    })
    expect(
      paramsOf(
        await client.signRequest("https://api.example/orders", {
          replayable: true
        })
      )?.nonce
    ).toBeDefined()
  })

  test("refuses a contradiction in one options object; the per-call value wins across levels", async () => {
    const explicit = createSignerClient(signer, { nonce: null })
    expect(
      paramsOf(
        await explicit.signRequest("https://api.example/orders", {
          replayable: false
        })
      )?.nonce
    ).toBeDefined()
    expect(
      paramsOf(
        await createSignerClient(signer, { replayable: false }).signRequest(
          "https://api.example/orders",
          { nonce: null }
        )
      )?.nonce
    ).toBeUndefined()
    await expect(
      explicit.signRequest("https://api.example/orders", {
        replayable: true,
        nonce: "given"
      })
    ).rejects.toMatchObject({ code: "INVALID_OPTIONS" })
    await expect(
      createSignerClient(signer, {
        replayable: true,
        nonce: "given"
      }).signRequest("https://api.example/orders")
    ).rejects.toMatchObject({ code: "INVALID_OPTIONS" })
  })

  test("uses the client's nonce whenever the request takes one", async () => {
    let issued = 0
    const client = createSignerClient(signer, {
      nonce: async () => `issued-${++issued}`,
      serverConfigs: {
        "https://api.example": {
          route_policies: { "/orders": {}, default: { nonce: "optional" } }
        }
      }
    })
    expect(
      paramsOf(
        await client.signRequest("https://api.example/feed", {
          replayable: false
        })
      )?.nonce
    ).toBe("issued-1")
    for (const options of [{ replayable: true }, { nonce: null }] as const) {
      expect(
        paramsOf(await client.signRequest("https://api.example/feed", options))
          ?.nonce
      ).toBeUndefined()
      expect(
        paramsOf(
          await client.signRequest("https://api.example/orders", options)
        )?.nonce
      ).toMatch(/^issued-/)
    }
    expect(
      paramsOf(
        await client.signRequest("https://api.example/orders", {
          replayable: false,
          nonce: "given"
        })
      )?.nonce
    ).toBe("given")
  })

  test("caps a preference without a document at 60 seconds", async () => {
    const request = await createSignerClient(signer, {
      preferReplayable: true,
      ttlSeconds: 120
    }).signRequest("https://api.example/orders")
    expect(paramsOf(request)?.nonce).toBeUndefined()
    expect(windowOf(request)).toBe(60)
    const explicit = await createSignerClient(signer, {
      ttlSeconds: 120
    }).signRequest("https://api.example/orders", { nonce: null })
    expect(windowOf(explicit)).toBe(120)
  })

  test("honours replayable with an authorization policy", async () => {
    const client = createSignerClient(signer, {
      authorizationPolicy: {
        binding: "request-bound",
        components: [],
        preferReplayable: true,
        ttlSeconds: 60
      },
      serverConfigs: allowedEverywhere
    })
    expect(
      paramsOf(
        await client.signRequest("https://api.example/orders", {
          replayable: true
        })
      )?.nonce
    ).toBeUndefined()
    expect(
      paramsOf(await client.signRequest("https://api.example/orders"))?.nonce
    ).toBeDefined()
  })
})

describe("createSignerClient nonce retry", () => {
  afterEach(() => {
    setSystemTime()
  })

  const offer = (nonce: string) =>
    `sig=("@scheme" "@authority" "@method" "@path" "@query");keyid;created;expires;tag="erc8128"${nonce}`
  const refusal = (
    headers: Record<string, string> = {
      "www-authenticate": 'ERC8128 error="nonce_required"'
    },
    status = 401
  ) => new Response("refused", { status, headers })
  const stub = (responses: Response[], onCall?: (call: number) => void) => {
    const calls: Request[] = []
    const fetchImpl: typeof fetch = Object.assign(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        calls.push(input instanceof Request ? input : new Request(input, init))
        onCall?.(calls.length)
        return responses[calls.length - 1] ?? new Response("ok")
      },
      { preconnect: () => {} }
    )
    return { calls, fetch: fetchImpl }
  }
  const preferring = (fetchImpl: typeof fetch) =>
    createSignerClient(signer, { preferReplayable: true, fetch: fetchImpl })

  test("resends the same request once, signed again with a nonce", async () => {
    let cancelled = false
    const first = new Response(
      new ReadableStream({
        cancel() {
          cancelled = true
        }
      }),
      {
        status: 401,
        headers: { "www-authenticate": 'ERC8128 error="nonce_required"' }
      }
    )
    const start = Date.now()
    const { calls, fetch } = stub([first], (call) => {
      if (call === 1) setSystemTime(new Date(start + 10_000))
    })
    const response = await preferring(fetch).fetch(
      "https://api.example/orders?page=2",
      {
        method: "POST",
        headers: { "content-type": "application/json", "x-trace": "abc" },
        body: '{"item":1}'
      }
    )

    expect(response.status).toBe(200)
    expect(cancelled).toBe(true)
    expect(calls).toHaveLength(2)
    const [sent, resent] = calls as [Request, Request]
    expect(paramsOf(sent)?.nonce).toBeUndefined()
    expect(paramsOf(resent)?.nonce).toBeDefined()
    expect(paramsOf(resent)?.created).toBe((paramsOf(sent)?.created ?? 0) + 10)
    expect(resent.method).toBe(sent.method)
    expect(resent.url).toBe(sent.url)
    for (const name of ["content-type", "x-trace", "content-digest"]) {
      expect(resent.headers.get(name)).toBe(sent.headers.get(name))
    }
    expect(resent.headers.get("signature-input")).toStartWith("request=")
    expect(sent.headers.get("signature-input")).toStartWith("request=")
    expect(await sent.text()).toBe('{"item":1}')
    expect(await resent.text()).toBe('{"item":1}')
  })

  test("resends while another copy of the refused body is still held", async () => {
    const body = new Response("refused").body as ReadableStream
    const [held, returned] = body.tee()
    const { calls, fetch } = stub([
      new Response(returned, {
        status: 401,
        headers: { "www-authenticate": 'ERC8128 error="nonce_required"' }
      })
    ])
    const response = await preferring(fetch).fetch("https://api.example/orders")

    expect(response.status).toBe(200)
    expect(calls).toHaveLength(2)
    expect(await new Response(held).text()).toBe("refused")
  })

  test("keeps the Content-Type a body implies on both sends", async () => {
    const form = new FormData()
    form.set("field", "value")
    for (const body of [form, new URLSearchParams({ q: "1" })]) {
      const input = new Request("https://api.example/orders", {
        method: "POST",
        body
      })
      const contentType = new Request(input.clone()).headers.get("content-type")
      const { calls, fetch } = stub([refusal()])
      await preferring(fetch).fetch(input)
      expect(contentType).not.toBeNull()
      expect(calls).toHaveLength(2)
      for (const call of calls) {
        expect(call.headers.get("content-type")).toBe(contentType)
        expect(
          parseSignatureInputHeader(
            call.headers.get("signature-input") ?? ""
          )[0]?.components.map(({ name }) => name)
        ).toContain("content-type")
      }
    }
  })

  test("resends a streamed body and a Request input's body", async () => {
    const streamed = stub([refusal()])
    await preferring(streamed.fetch).fetch("https://api.example/orders", {
      method: "POST",
      body: new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("streamed"))
          controller.close()
        }
      }),
      duplex: "half"
    } as RequestInit)
    expect(streamed.calls).toHaveLength(2)
    expect(await streamed.calls[0]?.text()).toBe("streamed")
    expect(await streamed.calls[1]?.text()).toBe("streamed")

    const fromRequest = stub([refusal()])
    const input = new Request("https://api.example/orders", {
      method: "PUT",
      body: "from request"
    })
    await preferring(fromRequest.fetch).fetch(input)
    expect(fromRequest.calls).toHaveLength(2)
    expect(await fromRequest.calls[1]?.text()).toBe("from request")
    expect(await input.text()).toBe("from request")
  })

  test("retries for nonce_required, alone and in a Bearer-first challenge list", async () => {
    for (const challenge of [
      'ERC8128 error="nonce_required"',
      'Bearer realm="api", ERC8128 error="nonce_required"'
    ]) {
      const { calls, fetch } = stub([
        refusal({ "www-authenticate": challenge })
      ])
      await preferring(fetch).fetch("https://api.example/orders")
      expect(calls).toHaveLength(2)
    }
  })

  test("returns any other refusal untouched", async () => {
    for (const [headers, status] of [
      [{ "www-authenticate": 'ERC8128 error="bad_signature"' }, 401],
      [{ "www-authenticate": 'ERC8128 error="request_expired"' }, 401],
      [{ "www-authenticate": 'ERC8128 error="insufficient_scope"' }, 403],
      [
        {
          "accept-signature": offer(";nonce"),
          "www-authenticate": 'ERC8128 error="bad_signature"'
        },
        401
      ],
      [{ "accept-signature": offer("") }, 401],
      [{ "accept-signature": "not a dictionary" }, 401]
    ] as const) {
      const { calls, fetch } = stub([refusal({ ...headers }, status)])
      const response = await preferring(fetch).fetch(
        "https://api.example/orders"
      )
      expect(response.status).toBe(status)
      expect(calls).toHaveLength(1)
    }
  })

  test("falls back to an Accept-Signature that requires a nonce", async () => {
    const { calls, fetch } = stub([
      refusal({ "accept-signature": offer(";nonce") })
    ])
    await preferring(fetch).fetch("https://api.example/orders")
    expect(calls).toHaveLength(2)
  })

  test("never retries an explicit nonce-less request, a default client or a request with a nonce", async () => {
    const attempts = async (
      send: (fetchImpl: typeof fetch) => Promise<Response>
    ) => {
      const { calls, fetch } = stub([refusal()])
      await send(fetch)
      return calls.length
    }
    const url = "https://api.example/orders"
    expect(
      await attempts((f) => preferring(f).fetch(url, { nonce: null }))
    ).toBe(1)
    expect(
      await attempts((f) => preferring(f).fetch(url, { replayable: true }))
    ).toBe(1)
    expect(
      await attempts((f) =>
        createSignerClient(signer, { nonce: null, fetch: f }).fetch(url)
      )
    ).toBe(1)
    expect(
      await attempts((f) => createSignerClient(signer, { fetch: f }).fetch(url))
    ).toBe(1)
    expect(
      await attempts((f) => preferring(f).fetch(url, { nonce: "given" }))
    ).toBe(1)
  })

  test("retries at most once", async () => {
    const { calls, fetch } = stub([refusal(), refusal()])
    const response = await preferring(fetch).fetch("https://api.example/orders")
    expect(response.status).toBe(401)
    expect(calls).toHaveLength(2)
  })

  test("does not resend once the signal is aborted", async () => {
    const controller = new AbortController()
    const { calls, fetch } = stub([refusal()], () => controller.abort())
    await expect(
      preferring(fetch).fetch("https://api.example/orders", {
        signal: controller.signal
      })
    ).rejects.toMatchObject({ name: "AbortError" })
    expect(calls).toHaveLength(1)
  })

  test("retries through signedFetch and with an authorization policy", async () => {
    const direct = stub([refusal()])
    await preferring(direct.fetch).signedFetch("https://api.example/orders")
    expect(direct.calls).toHaveLength(2)

    const authorized = stub([refusal()])
    await createSignerClient(signer, {
      authorizationPolicy: {
        binding: "request-bound",
        components: [],
        preferReplayable: true,
        ttlSeconds: 60
      },
      fetch: authorized.fetch,
      preferReplayable: true,
      serverConfigs: allowedEverywhere
    }).fetch("https://api.example/orders")
    expect(authorized.calls).toHaveLength(2)
    expect(paramsOf(authorized.calls[0] as Request)?.nonce).toBeUndefined()
    expect(paramsOf(authorized.calls[1] as Request)?.nonce).toBeDefined()
  })
})

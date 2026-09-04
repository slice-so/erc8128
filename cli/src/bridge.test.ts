import { afterEach, describe, expect, mock, spyOn, test } from "bun:test"
import { createSignerClient } from "@slicekit/erc8128"
import { privateKeyToAccount } from "viem/accounts"
import { forwardMcpBridgeMessage } from "./bridge"

const account = privateKeyToAccount(`0x${"77".repeat(32)}`)

afterEach(() => {
  mock.restore()
})

describe("signed MCP bridge", () => {
  test("covers the conformance headers and content digest", async () => {
    let forwarded: Request | null = null
    spyOn(globalThis, "fetch").mockImplementation(
      Object.assign(
        async (input: RequestInfo | URL, init?: RequestInit) => {
          forwarded = new Request(input, init)
          return Response.json({ id: 1, jsonrpc: "2.0", result: {} })
        },
        { preconnect: () => undefined }
      )
    )
    const client = createSignerClient({
      address: account.address,
      chainId: 8453,
      signMessage: (message) =>
        account.signMessage({ message: { raw: message } })
    })

    const response = await forwardMcpBridgeMessage(
      client,
      "https://api.slice.so/mcp",
      {
        id: 1,
        jsonrpc: "2.0",
        method: "tools/call",
        params: {
          arguments: { productId: 1, slicerId: 7 },
          name: "slice_get_private_product"
        }
      }
    )

    expect(response.status).toBe(200)
    expect(forwarded).not.toBeNull()
    const request = forwarded as never as Request
    const signatureInput = request.headers.get("signature-input") ?? ""
    expect(request.headers.get("mcp-protocol-version")).toBe("2026-07-28")
    expect(request.headers.get("mcp-method")).toBe("tools/call")
    expect(request.headers.get("mcp-name")).toBe("slice_get_private_product")
    expect(request.headers.get("content-digest")).not.toBeNull()
    expect(signatureInput).toContain('"content-digest"')
    expect(signatureInput).toContain('"mcp-protocol-version"')
    expect(signatureInput).toContain('"mcp-method"')
    expect(signatureInput).toContain('"mcp-name"')
    expect(await request.json()).toMatchObject({
      params: {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28"
        }
      }
    })
  })
})

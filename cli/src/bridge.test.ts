import { expect, test } from "bun:test"
import { createSignerClient } from "@slicekit/erc8128"
import { forwardMcpBridgeMessage } from "./bridge"

const signer = {
  address: "0x1111111111111111111111111111111111111111" as const,
  chainId: 8453,
  signMessage: async () => `0x${"11".repeat(65)}` as `0x${string}`
}

test("forwards each MCP message with a fresh signed envelope", async () => {
  const requests: Request[] = []
  const fetchImpl: typeof fetch = Object.assign(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init)
      requests.push(request.clone())
      return Response.json({ id: 1, jsonrpc: "2.0", result: {} })
    },
    { preconnect: () => {} }
  )
  const client = createSignerClient(signer, {
    fetch: fetchImpl
  })
  const message = {
    id: 1,
    jsonrpc: "2.0",
    method: "tools/call",
    params: { arguments: {}, name: "slice_get_context" }
  } as const

  await forwardMcpBridgeMessage(client, "https://api.slice.so/mcp", message)
  await forwardMcpBridgeMessage(client, "https://api.slice.so/mcp", message)

  expect(requests).toHaveLength(2)
  for (const request of requests) {
    expect(request.headers.get("mcp-protocol-version")).toBe("2026-07-28")
    expect(request.headers.get("mcp-method")).toBe("tools/call")
    expect(request.headers.get("mcp-name")).toBe("slice_get_context")
    expect(request.headers.get("content-digest")).toMatch(/^sha-256=:/)
    expect(request.headers.get("signature-input")).toContain(
      '"mcp-protocol-version" "mcp-method" "mcp-name"'
    )
    expect(await request.json()).toMatchObject({
      params: {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28"
        }
      }
    })
  }
  expect(requests[0]?.headers.get("signature-input")).not.toBe(
    requests[1]?.headers.get("signature-input")
  )
})

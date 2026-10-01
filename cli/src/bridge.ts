import { readFile } from "node:fs/promises"
import { createInterface } from "node:readline"
import type { JSONValue } from "@modelcontextprotocol/core/internal"
import {
  createDelegatedSignerClient,
  createSignerClient,
  type DelegationChain,
  type SignerClient
} from "@slicekit/erc8128"
import { createSigner } from "./wallet"

const protocolVersion = "2026-07-28"
const protocolVersionMetaKey = "io.modelcontextprotocol/protocolVersion"

type JsonRecord = { [key: string]: JSONValue }
type BridgeOptions = {
  accountMode?: "eoa"
  chainId: number
  delegationChain?: string
  interactive: boolean
  keyfile?: string
  keystore?: string
  password?: string
  privateKey?: string
  ttl: number
  url: string
}

const isJsonRecord = (value: JSONValue | undefined): value is JsonRecord =>
  value !== null && typeof value === "object" && !Array.isArray(value)

const parseBridgeOptions = (argv: readonly string[]): BridgeOptions => {
  const values = [...argv]
  const positional: string[] = []
  const options: Omit<BridgeOptions, "url"> = {
    chainId: 1,
    interactive: false,
    ttl: 60
  }
  const take = (name: string) => {
    const value = values.shift()
    if (value === undefined) throw new Error(`${name} requires a value.`)
    return value
  }
  while (values.length > 0) {
    const argument = values.shift() as string
    if (argument === "--account-mode") {
      const mode = take(argument)
      if (mode !== "eoa") throw new Error(`Invalid account mode: ${mode}.`)
      options.accountMode = mode
    } else if (argument === "--chain-id") {
      options.chainId = Number(take(argument))
    } else if (argument === "--delegation-chain") {
      options.delegationChain = take(argument)
    } else if (argument === "--interactive") {
      options.interactive = true
    } else if (argument === "--keyfile") {
      options.keyfile = take(argument)
    } else if (argument === "--keystore") {
      options.keystore = take(argument)
    } else if (argument === "--password") {
      options.password = take(argument)
    } else if (argument === "--private-key") {
      options.privateKey = take(argument)
    } else if (argument === "--ttl") {
      options.ttl = Number(take(argument))
    } else if (argument === "--help" || argument === "-h") {
      process.stderr.write(
        "Usage: erc8128 mcp <url> [--chain-id <id>] [--keyfile <path> | --keystore <path> | --private-key <key>] [--delegation-chain <path>] [--account-mode eoa]\n"
      )
      process.exit(0)
    } else if (argument.startsWith("-")) {
      throw new Error(`Unknown mcp option: ${argument}`)
    } else {
      positional.push(argument)
    }
  }
  if (
    positional.length !== 1 ||
    !Number.isSafeInteger(options.chainId) ||
    options.chainId <= 0 ||
    !Number.isSafeInteger(options.ttl) ||
    options.ttl < 1 ||
    options.ttl > 300
  ) {
    throw new Error(
      "mcp requires one URL, a valid chain ID, and a TTL from 1 to 300 seconds."
    )
  }
  const url = new URL(positional[0] as string)
  if (url.protocol !== "https:" && url.hostname !== "localhost") {
    throw new Error("mcp requires HTTPS except on localhost.")
  }
  return { ...options, url: url.toString() }
}

const createBridgeClient = async (options: BridgeOptions) => {
  const signer = await createSigner(options)
  if (options.delegationChain === undefined) {
    return createSignerClient(signer, {
      ttlSeconds: options.ttl,
      ...(options.accountMode === undefined
        ? {}
        : { accountMode: options.accountMode })
    })
  }
  const delegation = JSON.parse(
    await readFile(options.delegationChain, "utf8")
  ) as DelegationChain
  return createDelegatedSignerClient(signer, delegation, {
    allowLoopbackAudiences: new URL(options.url).hostname === "localhost",
    ttlSeconds: options.ttl,
    ...(options.accountMode === undefined
      ? {}
      : { accountMode: options.accountMode })
  })
}

const normalizeMessage = (value: JSONValue) => {
  if (!isJsonRecord(value) || value.jsonrpc !== "2.0") {
    throw new Error("Each stdio line must contain one JSON-RPC 2.0 message.")
  }
  if (typeof value.method !== "string") {
    throw new Error(
      "Only JSON-RPC requests and notifications can be forwarded."
    )
  }
  const params = isJsonRecord(value.params) ? { ...value.params } : {}
  const meta = isJsonRecord(params._meta) ? { ...params._meta } : {}
  const suppliedVersion = meta[protocolVersionMetaKey]
  if (suppliedVersion !== undefined && suppliedVersion !== protocolVersion) {
    throw new Error(`mcp supports MCP ${protocolVersion}.`)
  }
  meta[protocolVersionMetaKey] = protocolVersion
  params._meta = meta
  const normalized = { ...value, params }
  const name =
    value.method === "tools/call" && typeof params.name === "string"
      ? params.name
      : null
  if (value.method === "tools/call" && name === null) {
    throw new Error("tools/call requires params.name.")
  }
  return { message: normalized, method: value.method, name }
}

export const forwardMcpBridgeMessage = async (
  client: SignerClient,
  url: string,
  value: JSONValue
) => {
  const normalized = normalizeMessage(value)
  const headers = new Headers({
    "Content-Type": "application/json",
    "MCP-Protocol-Version": protocolVersion,
    "Mcp-Method": normalized.method
  })
  const components = ["content-type", "mcp-protocol-version", "mcp-method"]
  if (normalized.name !== null) {
    headers.set("Mcp-Name", normalized.name)
    components.push("mcp-name")
  }
  return client.fetch(
    url,
    {
      body: JSON.stringify(normalized.message),
      headers,
      method: "POST"
    },
    { components, contentDigest: "recompute" }
  )
}

const bridgeError = (id: JSONValue | undefined, error: Error) => ({
  error: { code: -32_000, message: error.message },
  id: id ?? null,
  jsonrpc: "2.0"
})

export const runMcpBridge = async (argv: readonly string[]) => {
  const options = parseBridgeOptions(argv)
  const client = await createBridgeClient(options)
  const input = createInterface({ crlfDelay: Infinity, input: process.stdin })
  for await (const line of input) {
    if (line.trim() === "") continue
    let value: JSONValue = null
    try {
      value = JSON.parse(line) as JSONValue
      const response = await forwardMcpBridgeMessage(client, options.url, value)
      if (response.status === 202) continue
      const text = await response.text()
      if (!response.ok) {
        throw new Error(
          `Remote MCP server returned ${response.status}: ${text.slice(0, 500)}`
        )
      }
      JSON.parse(text) as JSONValue
      process.stdout.write(`${text}\n`)
    } catch (error) {
      const id = isJsonRecord(value) ? value.id : null
      process.stdout.write(
        `${JSON.stringify(
          bridgeError(
            id,
            error instanceof Error ? error : new Error("MCP bridge failed.")
          )
        )}\n`
      )
    }
  }
}

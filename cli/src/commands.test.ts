import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import {
  BoundedMemoryNonceStore,
  createDelegationChain,
  signDelegationGrant,
  type VerifyPolicy,
  verifyRequest
} from "@slicekit/erc8128"
import { recoverAddress, verifyMessage } from "viem"
import { privateKeyToAccount } from "viem/accounts"

// The CLI key in src/test-fixtures-keyfile.txt (well-known test key).
const cliAccount = privateKeyToAccount(
  "0x0123456789012345678901234567890123456789012345678901234567890123"
)
const issuer = privateKeyToAccount(`0x${"42".repeat(32)}`)
const cliDir = path.resolve(import.meta.dir, "..")
const keyfile = path.join(import.meta.dir, "test-fixtures-keyfile.txt")

const mcpPolicy: VerifyPolicy = {
  classBoundPolicies: [],
  contentDigest: "require",
  replayable: false,
  requiredCoveredHeadersWhenPresent: [
    "mcp-protocol-version",
    "mcp-method",
    "mcp-name"
  ],
  principal: "either",
  delegation: {
    allowLoopbackAudiences: true,
    permissionsSupported: true,
    requiredPermissions: ["mcp:call"],
    verifyStatuses: (contexts) => contexts.map(() => "valid")
  }
}

let server: ReturnType<typeof Bun.serve>
let origin: string
let workDir: string
let accountVerifications = 0

// A local resource server that verifies every request it receives.
beforeAll(async () => {
  workDir = await mkdtemp(path.join(tmpdir(), "erc8128-cli-commands-"))
  const nonceStore = new BoundedMemoryNonceStore()
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: async (request) => {
      const isMcp = new URL(request.url).pathname === "/mcp"
      const body = await request.clone().text()
      const result = await verifyRequest({
        request,
        nonceStore,
        verifyMessage: ({ address, message, signature }) => {
          accountVerifications += 1
          return verifyMessage({ address, message, signature })
        },
        verifyDigest: async ({ address, digest, signature }) =>
          (await recoverAddress({ hash: digest, signature })).toLowerCase() ===
          address.toLowerCase(),
        policy: isMcp ? mcpPolicy : {}
      })
      if (!result.ok) {
        return Response.json({ reason: result.reason }, { status: 401 })
      }
      const verified = {
        delegated: result.delegated,
        mode: result.params.mode ?? null,
        principal: result.principal.address.toLowerCase()
      }
      if (!isMcp) return Response.json({ body, ...verified })
      const message = JSON.parse(body) as { id?: number; method: string }
      if (message.id === undefined) return new Response(null, { status: 202 })
      return Response.json({
        id: message.id,
        jsonrpc: "2.0",
        result: {
          ...verified,
          method: request.headers.get("mcp-method"),
          name: request.headers.get("mcp-name")
        }
      })
    }
  })
  origin = `http://127.0.0.1:${server.port}`
})

afterAll(async () => {
  server.stop(true)
  await rm(workDir, { force: true, recursive: true })
})

const runCli = async (args: string[], stdin?: string) => {
  const env: Record<string, string> = {}
  for (const [name, value] of Object.entries(process.env)) {
    if (value !== undefined && !name.startsWith("ETH_")) env[name] = value
  }
  // Keep a developer's ~/.erc8128rc.json out of the run.
  env.HOME = workDir
  const child = Bun.spawn(["bun", "src/index.ts", ...args], {
    cwd: cliDir,
    env,
    stderr: "pipe",
    stdin: stdin === undefined ? "ignore" : "pipe",
    stdout: "pipe"
  })
  if (stdin !== undefined && child.stdin) {
    child.stdin.write(stdin)
    await child.stdin.end()
  }
  const [exitCode, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text()
  ])
  return { exitCode, stderr, stdout }
}

const writeDelegationChain = async (name: string, audience: string) => {
  const link = await signDelegationGrant({
    allowLoopbackAudiences: true,
    audiencePermissions: [{ audience, permissions: ["mcp:call"] }],
    delegate: { address: cliAccount.address, chainId: 1 },
    delegateProfile: "erc8128-eoa",
    epoch: 0,
    id: `0x${"ab".repeat(32)}`,
    issuer: { address: issuer.address, chainId: 1 },
    maxRequestValiditySeconds: 300,
    remainingDelegations: 0,
    requireNonReplayable: true,
    signer: {
      address: issuer.address,
      chainId: 1,
      signTypedData: (typedData) => issuer.signTypedData(typedData)
    },
    validUntil: Math.floor(Date.now() / 1000) + 3600
  })
  const file = path.join(workDir, name)
  await writeFile(
    file,
    JSON.stringify(
      createDelegationChain([link], { allowLoopbackAudiences: true })
    )
  )
  return file
}

const mcpLines = `${[
  {
    id: 1,
    jsonrpc: "2.0",
    method: "tools/call",
    params: { arguments: {}, name: "whoami" }
  },
  { jsonrpc: "2.0", method: "notifications/initialized" }
]
  .map((message) => JSON.stringify(message))
  .join("\n")}\n`

describe("erc8128 commands", () => {
  test("curl sends a signed request the resource server verifies", async () => {
    const before = accountVerifications
    const result = await runCli([
      "curl",
      "-X",
      "POST",
      "-H",
      "Content-Type: application/json",
      "-d",
      '{"item":1}',
      "--keyfile",
      keyfile,
      "--account-mode",
      "eoa",
      "--fail",
      `${origin}/orders`
    ])

    expect(result.exitCode).toBe(0)
    expect(JSON.parse(result.stdout)).toEqual({
      body: '{"item":1}',
      delegated: false,
      mode: "eoa",
      principal: cliAccount.address.toLowerCase()
    })
    // mode="eoa" verifies locally, without the account-code lookup.
    expect(accountVerifications).toBe(before)
  })

  test("curl --dry-run prints the signature it would send", async () => {
    const result = await runCli([
      "curl",
      "--dry-run",
      "--json",
      "--keyfile",
      keyfile,
      "--chain-id",
      "8453",
      "--account-mode",
      "eoa",
      "https://api.example.com/orders"
    ])

    expect(result.exitCode).toBe(0)
    const { headers } = JSON.parse(result.stdout) as {
      headers: Record<string, string>
    }
    expect(headers["signature-input"]).toContain(
      `keyid="eip155:8453:${cliAccount.address.toLowerCase()}"`
    )
    expect(headers["signature-input"]).toContain('mode="eoa"')
  })

  test("mcp bridges stdio JSON-RPC as signed requests", async () => {
    const result = await runCli(
      ["mcp", `${origin}/mcp`, "--keyfile", keyfile],
      mcpLines
    )

    expect(result.exitCode).toBe(0)
    // The notification is accepted with 202 and produces no output line.
    expect(result.stdout.trim().split("\n")).toHaveLength(1)
    expect(JSON.parse(result.stdout)).toEqual({
      id: 1,
      jsonrpc: "2.0",
      result: {
        delegated: false,
        method: "tools/call",
        mode: null,
        name: "whoami",
        principal: cliAccount.address.toLowerCase()
      }
    })
  })

  test("mcp signs as the delegate of a per-audience grant", async () => {
    const chain = await writeDelegationChain("granted.json", origin)
    const result = await runCli(
      [
        "mcp",
        `${origin}/mcp`,
        "--keyfile",
        keyfile,
        "--delegation-chain",
        chain
      ],
      mcpLines
    )

    expect(result.exitCode).toBe(0)
    expect(JSON.parse(result.stdout).result).toMatchObject({
      delegated: true,
      principal: issuer.address.toLowerCase()
    })
  })

  test("mcp refuses a delegation that does not grant the server's origin", async () => {
    const chain = await writeDelegationChain(
      "elsewhere.json",
      "https://other.example"
    )
    const result = await runCli(
      [
        "mcp",
        `${origin}/mcp`,
        "--keyfile",
        keyfile,
        "--delegation-chain",
        chain
      ],
      mcpLines
    )

    expect(result.exitCode).toBe(1)
    expect(result.stdout).toBe("")
    expect(result.stderr).toContain(`does not grant ${origin}`)
  })

  test("mcp rejects a delegation chain file in the retired grant format", async () => {
    const file = path.join(workDir, "retired.json")
    await writeFile(
      file,
      JSON.stringify({
        links: [
          {
            grant: {
              audiences: [origin],
              permissions: ["mcp:call"]
            },
            signature: "0x01"
          }
        ]
      })
    )
    const result = await runCli(
      [
        "mcp",
        `${origin}/mcp`,
        "--keyfile",
        keyfile,
        "--delegation-chain",
        file
      ],
      mcpLines
    )

    expect(result.exitCode).toBe(1)
    expect(result.stderr).toContain(`Invalid delegation chain ${file}`)
  })
})

import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import path from "node:path"
import type { BindingMode, ReplayMode } from "@slicekit/erc8128"
import { Command } from "commander"
import type { CliOptions } from "./types"

const CLI_VERSION = resolveCliVersion()

export const parseMcpSubcommand = (
  argv: readonly string[] = process.argv
): string[] | null => (argv[2] === "mcp" ? argv.slice(3) : null)

type CurlCommandOptions = {
  request: string
  header: string[]
  data?: string
  output?: string
  include?: boolean
  verbose?: boolean
  json?: boolean
  fail?: boolean
  dryRun?: boolean
  privateKey?: string
  keyfile?: string
  keyid?: string
  keystore?: string
  password?: string
  interactive?: boolean
  chainId?: number
  binding: BindingMode
  replay: ReplayMode
  ttl: number
  components: string[]
}

export function parseArgs(
  argv: string[] = process.argv,
  options: { exitOverride?: boolean } = {}
): CliOptions {
  const config = loadConfig(argv)
  if (
    argv.some(
      (argument) =>
        argument === "--password" || argument.startsWith("--password=")
    )
  ) {
    console.error(
      "Warning: --password can be exposed through shell history and process listings; prefer --interactive or ETH_KEYSTORE_PASSWORD."
    )
  }
  const program = new Command()
  let parsed: CliOptions | undefined

  if (options.exitOverride) {
    program.exitOverride()
  }

  program
    .name("erc8128")
    .description("ERC-8128 tools")
    .version(CLI_VERSION)
    .command("curl")
    .description("Sign and send a curl-like HTTP request with ERC-8128")
    .argument("<url>", "URL to fetch")
    .option("--config <path>", "Path to .erc8128rc.json")
    .option("-X, --request <method>", "HTTP method", config.method ?? "GET")
    .option("-H, --header <header>", "Add header (repeatable)", collect, [
      ...(config.headers ?? [])
    ])
    .option(
      "-d, --data <data>",
      "Request body (use @file or @- for stdin)",
      config.data
    )
    .option("-o, --output <file>", "Write response to file")
    .option(
      "-i, --include",
      "Include response headers in output",
      config.include ?? false
    )
    .option("-v, --verbose", "Show request details", config.verbose ?? false)
    .option("--json", "Output response as JSON", config.json ?? false)
    .option(
      "--dry-run",
      "Sign only, do not send the request",
      config.dryRun ?? false
    )
    .option(
      "--fail",
      "Exit non-zero for non-2xx responses",
      config.fail ?? false
    )
    .option("--private-key <key>", "Raw private key (⚠️  insecure)")
    .option(
      "--keyfile <path>",
      "Path to a raw private key file",
      config.keyfile
    )
    .option(
      "--keyid <keyid>",
      "Expected key id (eip155:<chainId>:<address>)",
      config.keyid
    )
    .option(
      "--keystore <path>",
      "Path to encrypted keystore file",
      config.keystore
    )
    .option("--password <pass>", "Keystore password")
    .option(
      "--interactive",
      "Prompt interactively for sensitive values (e.g. keystore password)",
      config.interactive ?? false
    )
    .option("--chain-id <id>", "Chain ID", parseIntOption, config.chainId)
    .option(
      "--binding <mode>",
      "Binding mode: request-bound | class-bound",
      validateBinding,
      config.binding ?? "request-bound"
    )
    .option(
      "--replay <mode>",
      "Replay mode: non-replayable | replayable",
      validateReplay,
      config.replay ?? "non-replayable"
    )
    .option(
      "--ttl <seconds>",
      "Signature TTL in seconds",
      parseIntOption,
      config.ttl ?? 60
    )
    .option(
      "--components <component>",
      "Additional components to sign (repeatable, comma-separated)",
      collect,
      [...(config.components ?? [])]
    )
    .action((url: string, options: CurlCommandOptions) => {
      const keyIdInfo =
        typeof options.keyid === "string"
          ? parseKeyId(options.keyid)
          : undefined
      const chainId = resolveChainId(options.chainId, keyIdInfo)
      const components = normalizeComponents(options.components)
      const normalizedUrl = normalizeUrl(url)

      if (options.binding === "class-bound" && components.length === 0) {
        throw new Error("components are required for class-bound signatures.")
      }

      parsed = {
        method: String(options.request).toUpperCase(),
        headers: options.header,
        data: options.data,
        output: options.output,
        include: Boolean(options.include),
        verbose: Boolean(options.verbose),
        json: Boolean(options.json),
        fail: Boolean(options.fail),
        dryRun: Boolean(options.dryRun),
        privateKey: options.privateKey,
        keyfile: options.keyfile,
        keyid: options.keyid,
        keyIdAddress: keyIdInfo?.address,
        keystore: options.keystore,
        password: options.password,
        interactive: Boolean(options.interactive),
        chainId,
        binding: options.binding,
        replay: options.replay,
        ttl: options.ttl,
        components,
        url: normalizedUrl
      }
    })

  program.parse(argv)

  if (!parsed) {
    program.help()
    throw new Error("No command provided.")
  }

  return parsed
}

function collect(value: string, previous: string[]): string[] {
  return previous.concat([value])
}

function parseIntOption(value: string): number {
  const parsed = Number.parseInt(value, 10)
  if (Number.isNaN(parsed)) {
    throw new Error(`Invalid number: ${value}`)
  }
  return parsed
}

function resolveChainId(
  chainId: number | undefined,
  keyIdInfo?: { chainId: number }
): number {
  if (typeof chainId === "number" && keyIdInfo) {
    if (chainId !== keyIdInfo.chainId) {
      throw new Error(
        `Key ID chain ID (${keyIdInfo.chainId}) does not match --chain-id (${chainId}).`
      )
    }
  }
  if (typeof chainId === "number") return chainId
  if (keyIdInfo) return keyIdInfo.chainId
  return 1
}

function validateBinding(value: string): BindingMode {
  if (value !== "request-bound" && value !== "class-bound") {
    throw new Error(
      `Invalid binding mode: ${value}. Must be 'request-bound' or 'class-bound'.`
    )
  }
  return value as BindingMode
}

function validateReplay(value: string): ReplayMode {
  if (value !== "non-replayable" && value !== "replayable") {
    throw new Error(
      `Invalid replay mode: ${value}. Must be 'non-replayable' or 'replayable'.`
    )
  }
  return value as ReplayMode
}

function normalizeComponents(components: string[]): string[] {
  return components
    .flatMap((component) => component.split(","))
    .map((component) => component.trim())
    .filter((component) => component.length > 0)
}

function parseKeyId(value: string): { chainId: number; address: string } {
  const parts = value.split(":")
  if (parts.length !== 3) {
    throw new Error(
      `Invalid keyid format: ${value}. Expected eip155:<chainId>:<address>.`
    )
  }

  const [namespace, chainIdRaw, addressRaw] = parts
  if (namespace !== "eip155") {
    throw new Error(`Invalid keyid namespace: ${namespace}. Expected eip155.`)
  }

  const chainId = parseIntOption(chainIdRaw)
  const address = addressRaw.startsWith("0x") ? addressRaw : `0x${addressRaw}`

  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error(`Invalid keyid address: ${addressRaw}.`)
  }

  return { chainId, address: address.toLowerCase() }
}

function normalizeUrl(url: string): string {
  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(url)) {
    return `https://${url}`
  }
  return url
}

function resolveCliVersion(): string {
  try {
    const packageJsonPath = new URL("../package.json", import.meta.url)
    const raw = readFileSync(packageJsonPath, "utf-8")
    const parsed = JSON.parse(raw) as { version?: string }
    if (typeof parsed.version === "string" && parsed.version.length > 0) {
      return parsed.version
    }
  } catch {
    // Keep CLI usable even if package metadata is unavailable.
  }
  return "0.0.0"
}

type CliConfig = {
  /** Default HTTP method. */
  method?: string
  /** Default headers to include. */
  headers?: string[]
  /** Default request body (`@file` or `@-` for stdin). */
  data?: string
  /** Include response headers in output. */
  include?: boolean
  /** Show request details. */
  verbose?: boolean
  /** Output the response as JSON. */
  json?: boolean
  /** Exit non-zero for non-2xx responses. */
  fail?: boolean
  /** Sign only, do not send the request. */
  dryRun?: boolean
  /** Path to private key file. */
  keyfile?: string
  /** Expected CAIP-10 key id (`eip155:chainId:address`) used to validate the signer and infer `chainId`. */
  keyid?: string
  /** Path to encrypted keystore file. */
  keystore?: string
  /** Prompt for the keystore password. */
  interactive?: boolean
  /** Default chain ID. */
  chainId?: number
  /** `"request-bound"` or `"class-bound"`. */
  binding?: BindingMode
  /** `"non-replayable"` or `"replayable"`. */
  replay?: ReplayMode
  /** Signature TTL in seconds. */
  ttl?: number
  /** Default components to sign. */
  components?: string[]
}

function loadConfig(argv: string[]): CliConfig {
  const configPath = resolveConfigPath(argv)
  if (!configPath) return {}

  try {
    const raw = readFileSync(configPath, "utf-8")
    const parsed = JSON.parse(raw) as CliConfig
    if (!parsed || typeof parsed !== "object") {
      throw new Error("Config must be a JSON object.")
    }

    if (parsed.headers && !Array.isArray(parsed.headers)) {
      throw new Error("Config.headers must be an array of strings.")
    }
    if (parsed.components && !Array.isArray(parsed.components)) {
      throw new Error("Config.components must be an array of strings.")
    }

    return parsed
  } catch (error) {
    if (error instanceof Error) {
      throw new Error(`Failed to load config: ${error.message}`)
    }
    throw error
  }
}

function resolveConfigPath(argv: string[]): string | undefined {
  const configFlagIndex = argv.indexOf("--config")
  if (configFlagIndex !== -1) {
    const value = argv[configFlagIndex + 1]
    if (!value) throw new Error("Missing value for --config.")
    return path.resolve(process.cwd(), value)
  }

  const inlineFlag = argv.find((arg) => arg.startsWith("--config="))
  if (inlineFlag) {
    const value = inlineFlag.split("=").slice(1).join("=")
    if (!value) throw new Error("Missing value for --config.")
    return path.resolve(process.cwd(), value)
  }

  const homePath = path.join(homedir(), ".erc8128rc.json")
  if (existsSync(homePath)) return homePath

  return undefined
}

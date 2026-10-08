# CLI Reference: erc8128

Command-line tool for signing HTTP requests with ERC-8128. `erc8128 curl` is curl with built-in Ethereum authentication; `erc8128 mcp` bridges an MCP host's stdio JSON-RPC to a remote MCP server as signed requests.

📚 **Full CLI guide:** [docs.slice.so/erc8128/cli](https://docs.slice.so/erc8128/cli)

## Install

```bash
# Global install
npm install -g @slicekit/erc8128-cli

# Or use directly with npx
npx @slicekit/erc8128-cli curl <url>
```

## Usage

```bash
erc8128 curl [options] <url>
erc8128 mcp <url> [options]
```

## Options

### HTTP

| Option | Description |
|--------|-------------|
| `-X, --request <method>` | HTTP method (default: GET) |
| `-H, --header <header>` | Add header (repeatable) |
| `-d, --data <data>` | Request body (`@file` or `@-` for stdin) |
| `-o, --output <file>` | Write response to file |
| `-i, --include` | Include response headers |
| `-v, --verbose` | Show request details |
| `--json` | Output response as JSON |
| `--dry-run` | Sign only, don't send |
| `--fail` | Exit non-zero for non-2xx |
| `--config <path>` | Path to config file |

### Wallet

| Option | Description |
|--------|-------------|
| `--keystore <path>` | Encrypted keystore file |
| `--password <pass>` | Keystore password |
| `--interactive` | Prompt for keystore password interactively |
| `--keyfile <path>` | Raw private key file (`-` for stdin) |
| `--private-key <key>` | Raw private key (⚠️ insecure) |

`ETH_PRIVATE_KEY` and `ETH_KEYSTORE_PASSWORD` env vars also supported.

**Wallet resolution order:** `--private-key` → `--keyfile` → `--keystore` → `ETH_PRIVATE_KEY` env var. If none are provided, the CLI exits with an error.

### ERC-8128

| Option | Description |
|--------|-------------|
| `--chain-id <id>` | Chain ID (default: 1) |
| `--binding <mode>` | `request-bound` \| `class-bound` |
| `--replay <mode>` | `non-replayable` \| `replayable`; with a TTL over 60s, a replayable signature needs a verifier with early invalidation |
| `--ttl <seconds>` | Signature TTL (default: 60) |
| `--account-mode eoa` | Sign `mode="eoa"` so verifiers skip the account-code lookup; only for keys without code |
| `--components <comp>` | Components to sign (repeatable, comma-separated) |
| `--keyid <keyid>` | Expected key id (`eip155:<chainId>:<address>`) used to validate the signer and infer `chainId` |

## Examples

### Basic GET

```bash
erc8128 curl --keystore ./key.json https://api.example.com/data
```

### Keystore with interactive password prompt

```bash
erc8128 curl --keystore ~/.ethereum/keystores/my-key --interactive https://api.example.com/data
```

### POST with JSON

```bash
erc8128 curl -X POST \
  -H "Content-Type: application/json" \
  -d '{"foo":"bar"}' \
  --keystore ./key.json \
  https://api.example.com/submit
```

### Using keyfile

```bash
erc8128 curl -X POST \
  -d @body.json \
  --keyfile ~/.keys/bot.key \
  --keyid eip155:8453:0xabc... \
  https://api.example.com/orders
```

### Dry run

```bash
erc8128 curl -X POST \
  -d @body.json \
  --keyfile ~/.keys/bot.key \
  --dry-run \
  https://api.example.com/orders
```

### Custom options

```bash
erc8128 curl \
  --keystore ./key.json \
  --chain-id 137 \
  --binding class-bound \
  --components "@authority,x-custom-header" \
  --replay replayable \
  --ttl 300 \
  https://api.example.com/data
```

### Piped input

```bash
echo '{"data":"value"}' | erc8128 curl -X POST \
  -H "Content-Type: application/json" \
  -d @- \
  --keyfile ~/.keys/bot.key \
  https://api.example.com/submit
```

### Environment variable

```bash
export ETH_PRIVATE_KEY=0x...
erc8128 curl https://api.example.com/data
```

## Config File

Store trusted defaults in `~/.erc8128rc.json`, or opt into another file with
`--config` (working-directory configs are not loaded automatically):

```json
{
  "chainId": 8453,
  "binding": "request-bound",
  "replay": "non-replayable",
  "ttl": 120,
  "keyfile": "~/.keys/bot.key",
  "keyid": "eip155:8453:0xabc...",
  "headers": ["Content-Type: application/json"],
  "components": ["x-idempotency-key"],
  "accountMode": "eoa"
}
```

The config applies to `erc8128 curl` only. Private keys, keystore passwords
and the output path are never read from it.

## MCP Bridge: erc8128 mcp

```bash
erc8128 mcp https://api.example.com/mcp --keyfile ~/.keys/agent.key
```

Each stdin line is one JSON-RPC 2.0 request or notification, posted with
`MCP-Protocol-Version: 2026-07-28`, `Mcp-Method` and (for `tools/call`)
`Mcp-Name`; the request-bound, non-replayable signature covers them and the
body's `Content-Digest`. Responses go to stdout one per line; a `202` writes
nothing. HTTPS is required except on loopback hosts.

| Option | Description |
|--------|-------------|
| `--keyfile`, `--keystore`, `--password`, `--interactive`, `--private-key` | Wallet, as for `curl` |
| `--chain-id <id>` | Chain ID (default: 1) |
| `--ttl <seconds>` | Signature TTL, 1 to 300 (default: 60) |
| `--account-mode eoa` | Sign `mode="eoa"`; only for keys without code |
| `--delegation-chain <path>` | Sign as the delegate of an ERC-8395 Delegation Chain |

The delegation file is the JSON of `createDelegationChain(...)`:
`{"links":[{"grant":{...},"signature":"0x..."}]}`. The leaf grant's
`delegate` must be the bridge's key on `--chain-id`, and its
`audiencePermissions` must include an entry for the MCP server's origin, or
the bridge refuses to start. Permissions apply only at their own audience.

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Any error: invalid arguments, signing or network failure, or a non-2xx response with `--fail` |

## Security Best Practices

- **Use keystore files** — Encrypted at rest, only decrypted in memory
- **Clear shell history** — If you used `--private-key`, clear it from history
- **Avoid scripts with raw keys** — Use environment variables injected at runtime
- **Use short TTLs** — Default 60s is good; shorter is better for sensitive operations

📖 See [CLI Guide](https://docs.slice.so/erc8128/cli) for more details.

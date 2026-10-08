# erc8128 CLI

CLI tool for signing HTTP requests with ERC-8128 (Ethereum HTTP signatures). It has two commands:

- `erc8128 curl` sends one signed request. Think of it as a curl extension that adds Ethereum-based authentication.
- `erc8128 mcp` bridges an MCP host's stdio JSON-RPC to a remote MCP server, signing every message, directly or as the delegate of an ERC-8395 Delegation Chain.

## Installation

```bash
npm install -g @slicekit/erc8128-cli
```

Or use directly with npx:

```bash
npx @slicekit/erc8128-cli curl <url>
```

## Usage

```bash
erc8128 curl [options] <url>
erc8128 mcp <url> [options]
```

### Minimal usage with config

If you have `.erc8128rc.json` set up, the minimal command is just:

```bash
erc8128 curl https://api.example.com/orders
```

### HTTP Options

```
-X, --request <method>    HTTP method (GET, POST, etc.) [default: GET]
-H, --header <header>...  Add header (can be specified multiple times)
-d, --data <data>         Request body (use @file or @- for stdin)
-o, --output <file>       Write response to file
-i, --include             Include response headers in output
-v, --verbose             Show request details
--json                    Output response as JSON
--dry-run                 Sign only, do not send the request
--fail                    Exit non-zero for non-2xx responses
--config <path>           Path to .erc8128rc.json
```

### Wallet Options

You can use the following options to provide a wallet:

```
--keystore <path>         Path to encrypted keystore file
--password <pass>         Keystore password
--interactive             Prompt for keystore password interactively
--keyfile <path>          Path to a raw private key file (use - for stdin) (⚠️ insecure)
--private-key <key>       Raw private key (⚠️ insecure)
```

**Environment Variables:**
- `ETH_PRIVATE_KEY` for raw private key auth (⚠️ insecure)
- `ETH_KEYSTORE_PASSWORD` for non-interactive keystore decryption

The wallet is resolved in this order: `--private-key`, `--keyfile`, `--keystore`, then `ETH_PRIVATE_KEY`. `erc8128 mcp` accepts the same wallet options.

⚠️ **Security Warning:** Using `--private-key` or `ETH_PRIVATE_KEY` is insecure as the key may be visible in shell history. Use `--keystore` for better security.

### ERC-8128 Options

You can use the following options to configure the ERC-8128 signature:

```
--chain-id <id>               Chain ID [default: 1]
--binding <mode>              request-bound | class-bound [default: request-bound]
--replay <mode>               non-replayable | replayable [default: non-replayable]
--ttl <seconds>               Signature TTL in seconds [default: 60]
--account-mode <mode>         eoa: sign mode="eoa" so verifiers skip the account-code lookup (keys without code only)
--components <component>...   Components to sign (can be specified multiple times)
                                - Additional components for request-bound signatures
                                - Required Components for class-bound signatures
--keyid <keyid>               Expected key id (eip155:chainId:address)
```

A replayable signature with a TTL of 60 seconds or less is invalidated by expiration alone, so any verifier accepting replayable signatures takes it. A longer one needs a verifier with early invalidation; others refuse it with `request_validity_too_long`.

## Examples

### Simple GET request

```bash
erc8128 curl --keystore ./keyfile.json https://api.example.com/data
```

### Keystore + interactive password prompt 

```bash
erc8128 curl \
  --keystore ~/.ethereum/keystores/my-key \
  --interactive \
  https://api.example.com/data
```

### POST with JSON data

```bash
erc8128 curl -X POST \
  -H "Content-Type: application/json" \
  -d '{"foo":"bar"}' \
  --keystore ./keyfile.json \
  https://api.example.com/submit
```

### Using keyfile + keyid

```bash
erc8128 curl -X POST \
  -d @body.json \
  --keyfile ~/.keys/bot.key \
  --keyid eip155:8453:0xabc... \
  https://api.example.com/orders
```

### Dry run (sign only)

```bash
erc8128 curl -X POST \
  -d @body.json \
  --keyfile ~/.keys/bot.key \
  --dry-run \
  https://api.example.com/orders
```

### Using private key 

```bash
erc8128 curl --private-key 0x... https://api.example.com/data
```

## Config

You can set defaults in `.erc8128rc.json`. The CLI looks for:

1. `--config <path>` if provided
2. `~/.erc8128rc.json`

Working-directory configs require explicit opt-in with
`--config ./.erc8128rc.json`. The config applies to `erc8128 curl`; `erc8128 mcp` reads none.

Example:

```json
{
  "chainId": 8453,
  "binding": "request-bound",
  "replay": "non-replayable",
  "ttl": 120,
  "keyfile": "/Users/you/.keys/bot.key",
  "keyid": "eip155:8453:0xabc...",
  "headers": ["Content-Type: application/json"],
  "components": ["x-idempotency-key"],
  "accountMode": "eoa"
}
```

Supported fields: `method`, `headers`, `data`, `include`, `verbose`, `json`, `dryRun`, `fail`, `keyfile`, `keystore`, `interactive`, `keyid`, `chainId`, `binding`, `replay`, `ttl`, `components` and `accountMode`. Private keys, keystore passwords and the output path are never read from a config file.

### With environment variable

```bash
export ETH_PRIVATE_KEY=0x...
erc8128 curl https://api.example.com/data
```

### Verbose output

```bash
erc8128 curl -v \
  --keystore ./keyfile.json \
  https://api.example.com/data
```

### Save response to file

```bash
erc8128 curl -o response.json \
  --keystore ./keyfile.json \
  https://api.example.com/data
```

### Include response headers

```bash
erc8128 curl -i \
  --keystore ./keyfile.json \
  https://api.example.com/data
```

### Custom chain ID and signature options

```bash
erc8128 curl \
  --chain-id 137 \
  --binding class-bound \
  --replay replayable \
  --ttl 300 \
  --keystore ./keyfile.json \
  https://api.example.com/data
```

## MCP Bridge

`erc8128 mcp` lets an MCP host that launches local stdio servers use a remote MCP server that authenticates with ERC-8128:

```bash
erc8128 mcp https://api.example.com/mcp --keyfile ~/.keys/agent.key
```

Each stdin line holds one JSON-RPC 2.0 request or notification. The bridge posts it with `Content-Type: application/json`, `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method` and, for `tools/call`, `Mcp-Name`; the request-bound, non-replayable signature covers those headers and the body's `Content-Digest`. Responses are written to stdout one per line (a `202` writes nothing), and a failed request becomes a JSON-RPC error. The URL must use HTTPS except on loopback hosts.

```
--keyfile, --keystore, --password, --interactive, --private-key
                              Wallet options, as for curl
--chain-id <id>               Chain ID [default: 1]
--ttl <seconds>               Signature TTL, 1 to 300 [default: 60]
--account-mode <mode>         eoa: sign mode="eoa" (keys without code only)
--delegation-chain <path>     Sign as the delegate of a Delegation Chain (JSON)
```

### Delegated requests

`--delegation-chain` takes the JSON of an ERC-8395 Delegation Chain, as returned by `createDelegationChain` from `@slicekit/erc8128`: `{"links":[{"grant":{...},"signature":"0x..."}]}`. The server authenticates the chain's root issuer as the principal.

- The leaf grant's `delegate` must be this key on `--chain-id` (`eip155:<chainId>:<address>`).
- Each `audiencePermissions` entry grants its permissions only at its `audience`. The bridge refuses to start unless the leaf grant has an entry for the MCP server's origin.
- The signature TTL never exceeds the chain's `maxRequestValiditySeconds` or the leaf grant's `validUntil`.

## How It Works

`erc8128 curl` uses the [ERC-8128](https://eips.ethereum.org/EIPS/eip-8128) standard to sign HTTP requests with Ethereum accounts. The signature is added to the request headers using the HTTP Message Signatures standard (RFC 9421).

The tool:
1. Creates an Ethereum signer from your wallet
2. Builds the HTTP request with your specified options
3. Signs the request according to ERC-8128
4. Sends the signed request and displays the response

## Development

```bash
# Install dependencies (from the repository root)
bun install

# Build
bun run build

# Test
bun run test

# Run locally
node dist/index.js --help
```

## License

MIT OR Apache-2.0

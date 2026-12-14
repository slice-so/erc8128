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

## Sign a request locally

Use an encrypted keystore and inspect the result without sending it.

```sh
erc8128 curl --keystore ./keyfile.json --interactive --dry-run https://api.example.com/data
```

See the [command reference](https://docs.slice.so/erc8128/cli/signature-options),
[wallet setup](https://docs.slice.so/erc8128/cli/wallet-options),
[configuration](https://docs.slice.so/erc8128/cli/configuration) and
[MCP bridge](https://docs.slice.so/erc8128/cli/mcp).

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

---
name: erc8128
description: Sign and verify HTTP requests with Ethereum wallets using ERC-8128. Use when building authenticated APIs that need wallet-based auth, making signed requests to ERC-8128 endpoints, implementing request verification in servers, or working with agent-to-server authentication. Covers both the @slicekit/erc8128 JS library and the erc8128 CLI.
---

# ERC-8128: Ethereum HTTP Signatures

ERC-8128 extends RFC 9421 (HTTP Message Signatures) with Ethereum wallet signing. It enables HTTP authentication using existing Ethereum keys—no new credentials needed.

📚 **Full documentation:** [docs.slice.so/erc8128](https://docs.slice.so/erc8128)

## When to Use

- **API authentication** — Wallets already onchain can authenticate to your backend
- **Agent auth** — Bots and agents sign requests with their operational keys
- **Replay protection** — Signatures include nonces and expiration
- **Request integrity** — Sign URL, method, headers, and body

## Packages

| Package | Purpose |
|---------|---------|
| `@slicekit/erc8128` | JS library for signing and verifying |
| `@slicekit/erc8128-cli` | CLI for signed requests (`erc8128 curl`) and a signed MCP stdio bridge (`erc8128 mcp`) |

## Library: @slicekit/erc8128

### Sign requests

```typescript
import { createSignerClient } from '@slicekit/erc8128'
import type { EthHttpSigner } from '@slicekit/erc8128'
import { privateKeyToAccount } from 'viem/accounts'

const account = privateKeyToAccount('0x...')

const signer: EthHttpSigner = {
  chainId: 1,
  address: account.address,
  signMessage: async (msg) => account.signMessage({ message: { raw: msg } }),
}

const client = createSignerClient(signer)

// Sign and send
const response = await client.fetch('https://api.example.com/orders', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ amount: '100' }),
})

// Sign only (returns new Request with signature headers)
const signedRequest = await client.signRequest('https://api.example.com/orders')
```

### Verify requests

```typescript
import { createUniversalAccountVerifier, createVerifierClient } from '@slicekit/erc8128'
import type { NonceStore } from '@slicekit/erc8128'
import { createPublicClient, http } from 'viem'
import { mainnet } from 'viem/chains'
import { verifySmartAccount } from './verifySmartAccount'

// NonceStore interface for replay protection
const nonceStore: NonceStore = {
  consume: async (key: string, ttlSeconds: number): Promise<boolean> => {
    // Return true if nonce was successfully consumed (first use)
    // Return false if nonce was already used (replay attempt)
  }
}

const publicClient = createPublicClient({ chain: mainnet, transport: http() })
const verifyMessage = createUniversalAccountVerifier({
  getCode: ({ address }) => publicClient.getCode({ address }),
  verifySmartAccount
})
const verifier = createVerifierClient({
  verifyMessage,
  nonceStore,
  defaults: { supportedChains: [mainnet.id] } // only the chain getCode reads
})

const result = await verifier.verifyRequest({ request: request })

if (result.ok) {
  console.log(`Authenticated: ${result.principal.address} on chain ${result.principal.chainId}`)
} else {
  console.log(`Failed: ${result.reason}`)
}
```

### Sign options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `binding` | `"request-bound"` \| `"class-bound"` | `"request-bound"` | What to sign |
| `nonce` | `string` \| function \| `null` | generated | A nonce makes the request Non-Replayable; `null` explicitly creates Replayable posture |
| `ttlSeconds` | `number` | `60` | Library default; use the shortest delivery-safe validity |
| `components` | `string[]` | — | Additional components to sign |
| `contentDigest` | `"auto"` \| `"recompute"` \| `"require"` \| `"off"` | `"auto"` | Content-Digest handling |

**request-bound**: Signs `@scheme`, `@authority`, `@method`, `@path`, and `@query` unconditionally, plus `content-digest` when a body is present and `content-type` when the request carries `Content-Type`. Each request is unique.

**class-bound**: Signs only the components you explicitly specify. Reusable across similar requests. Requires `components` array.

📖 See [Request Binding](https://docs.slice.so/erc8128/concepts/request-binding) for details.

### Verify policy

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `maxValiditySec` | `number` | `300` | Max allowed TTL |
| `clockSkewSec` | `number` | `30` | Allowed clock drift |
| `replayable` | `boolean` | `false` | Allow nonce-less signatures; one valid for over 60s also needs `replayableNotBefore` or `replayableInvalidated` |
| `classBoundPolicies` | `string[]` \| `string[][]` | — | Accepted class-bound component sets |

📖 See [Verifying Requests](https://docs.slice.so/erc8128/guides/verifying-requests) and [VerifyPolicy](https://docs.slice.so/erc8128/api/types#verifypolicy) for full options.

### Delegated authentication

Use EIP-712 Delegation Grants when a Root Account needs to authorize a
short-lived leaf signer with attenuated per-audience scopes, required
request components, maximum request validity, and non-replayable policy. Build and
sign each grant with `buildDelegationGrant` / `completeDelegationGrant`, then
create the leaf client with `createDelegatedSignerClient`. Verifiers enable the
extension with a `policy.delegation` batched status reader and optional required
scopes. HTTP loopback audiences are rejected by default; local
development must explicitly set `allowLoopbackAudiences: true` on grant
construction, the delegated signer client, and verifier delegation policy.

Delegated requests are large with post-quantum keys: a Slice ID session of a
post-quantum account sends about 14 to 16 KB of signature headers, and Slice
ID's profile admits up to 80 KiB of `ERC-8128-Delegation` beside the
request's signature. Raise
the verifier's server header limit where it is lower: Node.js accepts 16 KiB
of request headers by default (`--max-http-header-size`, or `maxHeaderSize`),
nginx and Apache 8 KB a header field (`large_client_header_buffers`,
`LimitRequestFieldSize`). Cloudflare Workers accept 128 KB. A server that
refuses them answers 431 or 400 before any verification runs.

## CLI: erc8128 curl and erc8128 mcp

For CLI usage, see [references/cli.md](references/cli.md).

Quick examples:

```bash
# GET with keystore
erc8128 curl --keystore ./key.json https://api.example.com/data

# POST with JSON
erc8128 curl -X POST \
  -H "Content-Type: application/json" \
  -d '{"foo":"bar"}' \
  --keyfile ~/.keys/bot.key \
  https://api.example.com/submit

# Dry run (sign only)
erc8128 curl --dry-run -d @body.json --keyfile ~/.keys/bot.key https://api.example.com

# MCP stdio bridge, optionally as a delegate
erc8128 mcp https://api.example.com/mcp --keyfile ~/.keys/agent.key \
  --delegation-chain ./delegation.json
```

📖 See [CLI Guide](https://docs.slice.so/erc8128/cli) for full documentation.

## Common Patterns

### Express middleware

```typescript
import { createUniversalAccountVerifier, createVerifierClient } from '@slicekit/erc8128'
import type { NonceStore } from '@slicekit/erc8128'
import { createPublicClient, http } from 'viem'
import { mainnet } from 'viem/chains'
import { verifySmartAccount } from './verifySmartAccount'

const publicClient = createPublicClient({ chain: mainnet, transport: http() })
const verifyMessage = createUniversalAccountVerifier({
  getCode: ({ address }) => publicClient.getCode({ address }),
  verifySmartAccount
})

// Implement NonceStore (Redis example)
const nonceStore: NonceStore = {
  consume: async (key, ttlSeconds) => {
    const result = await redis.set(key, '1', 'EX', ttlSeconds, 'NX')
    return result === 'OK'
  }
}

const verifier = createVerifierClient({
  verifyMessage,
  nonceStore,
  defaults: { supportedChains: [mainnet.id] } // only the chain getCode reads
})

async function erc8128Auth(req, res, next) {
  // Convert Express req to a Fetch API Request (use your own helper or a library like node-fetch)
  const fetchReq = toFetchRequest(req)
  const result = await verifier.verifyRequest({ request: fetchReq })

  if (!result.ok) {
    return res.status(401).json({ error: result.reason })
  }

  req.auth = {
    address: result.principal.address,
    chainId: result.principal.chainId
  }
  next()
}
```

### Agent signing (with key file)

```typescript
import { createSignerClient } from '@slicekit/erc8128'
import type { EthHttpSigner } from '@slicekit/erc8128'
import { privateKeyToAccount } from 'viem/accounts'
import { readFileSync } from 'fs'

const key = readFileSync(process.env.KEYFILE, 'utf8').trim()
const account = privateKeyToAccount(key as `0x${string}`)

const signer: EthHttpSigner = {
  chainId: Number(process.env.CHAIN_ID) || 1,
  address: account.address,
  signMessage: async (msg) => account.signMessage({ message: { raw: msg } }),
}

const client = createSignerClient(signer)

// Use client.fetch() for all authenticated requests
```

### Common verify failure reasons

| Reason | Meaning |
|--------|---------|
| `signature_missing` | Required `Signature` / `Signature-Input` headers not found |
| `request_expired` | Signature TTL has elapsed |
| `nonce_reused` | Nonce already consumed (replay attempt) |
| `invalid_keyid` | `keyid` doesn't match `eip155:<chainId>:<address>` format |
| `bad_signature` | Signature doesn't match the claimed address |
| `bad_content_digest` | Body was modified after signing |

Authentication failures use the `ERC8128` challenge scheme and RFC 9457
problem details when a body is sent. See
[VerifyFailReason](https://docs.slice.so/erc8128/api/types#verifyfailreason) for
the complete final error vocabulary and status mappings.

## Key Management

For agents and automated systems:

| Method | Security | Use Case |
|--------|----------|----------|
| `--keystore --interactive` | High | Encrypted JSON keystore, password prompted interactively |
| `--keystore --password` | High | Encrypted JSON keystore, password via flag or `ETH_KEYSTORE_PASSWORD` env |
| `--keyfile` | Medium | Unencrypted key file, file permissions for protection |
| `ETH_PRIVATE_KEY` | Low | Environment variable, avoid in production |
| Signing service | High | Delegate to external service (SIWA, AWAL) |

## Documentation

- **Full docs:** [docs.slice.so/erc8128](https://docs.slice.so/erc8128)
- **Quick Start:** [docs.slice.so/erc8128/getting-started/quick-start](https://docs.slice.so/erc8128/getting-started/quick-start)
- **Concepts:** [docs.slice.so/erc8128/concepts/overview](https://docs.slice.so/erc8128/concepts/overview)
- **API Reference:** [docs.slice.so/erc8128/api/signRequest](https://docs.slice.so/erc8128/api/signRequest)
- **ERC-8128 Spec:** [GitHub](https://github.com/slice-so/ERCs/blob/1ef11c99d1740393a1ad705c46c0fd2b2b37c3b8/ERCS/erc-8128.md)

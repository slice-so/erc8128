# @slicekit/erc8128

Sign and verify HTTP requests with Ethereum accounts using ERC-8128. The
package implements the base profile and its ERC-8395 delegated-authentication
extension on top of RFC 9421, RFC 9530, and RFC 9651.

## Features

- **Fetch-native** — Works with standard `Request`, `Response`, and `fetch` APIs in browsers, workers, Node.js, Bun, and Deno.
- **Secure defaults** — Request-bound, non-replayable signatures with a generated nonce and a 60-second validity window.
- **Universal accounts** — Supports EOAs, deployed ERC-1271 accounts, and counterfactual ERC-6492 accounts.
- **Delegated principals** — Supports recursive, attenuated EIP-712 delegation chains with per-audience permission, validity, and revocation constraints.
- **Runtime repair hints** — Parses and emits exact `Accept-Signature` component and parameter requirements.
- **Standards-compliant HTTP** — Uses HTTP Message Signatures, Content-Digest, and Structured Fields.

## Installation

```sh
npm install @slicekit/erc8128
```

## Quick start

### Sign a request

Create an `EthHttpSigner` from an Ethereum account and use the signer client to sign or send requests.

```ts
import { createSignerClient } from "@slicekit/erc8128"
import { privateKeyToAccount } from "viem/accounts"

const account = privateKeyToAccount("0x...")
const signer = {
  address: account.address,
  chainId: 1,
  signMessage: (message: Uint8Array) =>
    account.signMessage({ message: { raw: message } })
}

const client = createSignerClient(signer)
// For an account without code, add `accountMode: "eoa"` to the signer so
// verifiers can skip the account-code lookup.

const signed = await client.signRequest("https://api.example.com/orders", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ amount: "100" })
})

// Or sign and send in one operation:
const response = await client.fetch("https://api.example.com/orders", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ amount: "100" })
})
```

The signer adds `Signature-Input`, `Signature`, and, when the request has content, a verified `Content-Digest` header.

### Verify a request

Bind a message verifier and an atomic nonce store once, then verify each incoming request.

```ts
import {
  BoundedMemoryNonceStore,
  createVerifierClient
} from "@slicekit/erc8128"
import { createPublicClient, http } from "viem"
import { mainnet } from "viem/chains"

const publicClient = createPublicClient({
  chain: mainnet,
  transport: http()
})

const verifier = createVerifierClient({
  nonceStore: new BoundedMemoryNonceStore(),
  verifyMessage: ({ address, message, signature }) =>
    publicClient.verifyMessage({ address, message, signature })
})

const result = await verifier.verifyRequest({ request })

if (result.ok) {
  console.log(result.principal.address, result.principal.chainId)
} else {
  console.error(result.reason)
}
```

`BoundedMemoryNonceStore` is intended for bounded single-process use. Use `createRedisNonceStore`, `createUniqueInsertNonceStore`, or another atomic persistent implementation in distributed production deployments.

## Core API

### `createSignerClient(signer, options?)`

Creates a reusable signing client.

```ts
const client = createSignerClient(signer, {
  ttlSeconds: 30,
  contentDigest: "auto"
})

await client.signRequest(input, init, options)
await client.fetch(input, init, options)
client.setServerConfig(origin, discoveryDocument)
```

### `createVerifierClient(config)`

Creates a reusable verifier with bound cryptographic and replay-protection dependencies.

```ts
const verifier = createVerifierClient({
  verifyMessage,
  verifyDigest,
  nonceStore,
  defaults: {
    maxValiditySec: 120,
    replayable: false
  }
})
```

`verifyDigest` is required when accepting delegated EIP-712 grant proofs.

### `verifyRequest(args)`

Verifies one signed request. A successful direct result identifies the same account as `principal` and `signer`; a delegated result identifies the initial issuer as `principal`, the leaf delegate as `signer`, and includes the ordered `delegationIds`.

```ts
type VerifyResult =
  | {
      ok: true
      principal: { address: Address; chainId: number }
      signer: { address: Address; chainId: number }
      delegated: false
      replay: "non-replayable" | "replayable"
      binding: "request-bound" | "class-bound"
    }
  | {
      ok: true
      principal: { address: Address; chainId: number }
      signer: { address: Address; chainId: number } | { keyid: string }
      delegated: true
      delegationIds: Hex[]
      replay: "non-replayable" | "replayable"
      binding: "request-bound" | "class-bound"
    }
  | { ok: false; reason: VerifyFailReason; detail?: string }
```

### Universal account verification

`createUniversalAccountVerifier` and `createUniversalAccountDigestVerifier` classify an account by its onchain code:

1. ERC-6492 signatures are sent to the supplied smart-account verifier.
2. Code-bearing accounts are verified through ERC-1271.
3. Code-free accounts use strict EOA recovery.

The built-in EOA path requires canonical secp256k1 public-key recovery and Keccak-256, which are not available through WebCrypto's `SubtleCrypto` API.

### Delegated requests

Build and sign an EIP-712 grant, create a chain, then give the leaf signer a delegated client.

```ts
import {
  buildDelegationGrant,
  completeDelegationGrant,
  createDelegatedSignerClient,
  createDelegationChain
} from "@slicekit/erc8128"

const prepared = buildDelegationGrant({
  issuer,
  delegate,
  audiencePermissions: [
    { audience: "https://api.example.com", permissions: ["orders:read"] }
  ],
  id,
  epoch: 0,
  validUntil,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 0,
  delegateProfile: "erc8128-eoa",
  requireNonReplayable: true
})

const link = completeDelegationGrant(
  prepared,
  await issuerSigner.signTypedData(prepared.typedData)
)
const chain = createDelegationChain([link])
const delegated = createDelegatedSignerClient(delegateSigner, chain)

const request = await delegated.signRequest(
  "https://api.example.com/orders"
)
```

A wallet signs typed data only for the chain it is on. Pass that chain as
`signingChainId` and the grant's EIP-712 domain names it: the link then
carries the signing chain ID, unless it is the issuer's own chain, which the
domain uses by default. It carries no authority: Account checks, revocation
reads, epochs and registry handles always use the issuer's chain. Compute a
grant's digest with `hashDelegationLink(link)`, which takes the domain chain
from the link; a JWK child's `parentGrantHash`, and so its registry handle,
binds its parent's signing chain ID.

ERC-8395's canonical registry address and runtime code hash are still
unassigned. This package pins the Slice reference-deployment candidate and
must not present that candidate deployment as final until those values are
assigned.

`formatDelegationAuthorization(typedData)` formats a prepared grant for signing
review, including the intent summary and grouped fields used by Slice ID. It
lists each Audience but not its permission tokens, which mean only what their
service defines: present those with each service's own descriptions. It does
not verify grant proofs or authorize requests. The display definition is kept aligned with the
`registry/slice` submission in the
[ERC-7730 registry](https://github.com/ethereum/clear-signing-erc7730-registry).
The submission JSON and renderer fixtures are not shipped in this package.

Redirect targets are never signed automatically: a server-controlled redirect
must not authorize a new wallet signature over a different origin, method,
path, or body. The signer signs only the caller-supplied request; callers may
explicitly inspect a redirect and construct a separate signed request.

Verifiers opt in through `policy.delegation`, supply a batch `verifyStatuses`
callback, and may require permissions. HTTP loopback audiences are rejected by
default; local development must opt in at grant creation and at the parsing,
signing, or verification boundary that consumes the grant. Deterministic
EIP-712 hashing and CBOR serialization are independent of that runtime
transport policy.

Delegates use `erc8128` for Universal Account verification, `erc8128-eoa`
for issuer-authorized local ECDSA, or `ecdsa-p256-sha256` for a canonical
public P-256 JWK. Registered delegates sign HTTP signature bases directly
using their algorithm and are identified by their JWK Thumbprint URI.
Their child grants sign the 66-byte EIP-712 input `0x1901 || domainSeparator || hashStruct`.
Ethereum grant proofs sign its digest. Other registered algorithms are
currently unsupported.

Each `audiencePermissions` entry grants its tokens only at its `audience`; the
entries' audiences are the grant's Audiences, and an entry may hold no tokens.
`getAudiencePermissions(grant.audiencePermissions, origin)` returns one origin's tokens,
or `null` outside the Audiences. `buildDelegationGrant` orders entries by
audience and their tokens ascending. A child may keep a subset of its parent's
Audiences and, at each, a subset of the parent's tokens there; omitted tokens
are not inherited. Each child must decrease `remainingDelegations`; zero
prevents further delegation.
`verifyStatuses` receives each grant's derived `revocationAccount` and
`registryHandle`, including inherited registry namespaces for JWK issuers.
Applications can restrict registered algorithms with
`delegation.registeredDelegateProfiles` (`[]` permits only Ethereum profiles)
and apply additional local chain rules through `delegation.validateChain`.
That synchronous callback runs per candidate, before proof verification and
nonce consumption, with the request's `DelegationFieldResolution`: the decoded
chain with its effective authority, grant digests and revocation contexts, each
link's Delegate ID, and each link's received CBOR size. Every candidate of one
request receives the same resolution object, so the callback can memoize its
result by identity. It must perform no I/O and must not mutate the resolution.

## Options

### Signing options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `binding` | `"request-bound" \| "class-bound"` | `"request-bound"` | Select the component coverage posture. |
| `nonce` | `string \| function \| null` | generated | A nonce makes the request non-replayable; `null` deliberately omits it. |
| `accountMode` | `"eoa"` | none | Signs the `mode="eoa"` parameter so verifiers skip the account-code lookup. Set it only when the signing Account has no code. |
| `ttlSeconds` | `number` | `60` | Maximum interval between `created` and `expires`. |
| `created` / `expires` | `number` | current time / TTL | Explicit Unix timestamps. |
| `label` | `string` | `"request"` | HTTP Message Signature label. |
| `contentDigest` | `"auto" \| "recompute" \| "require" \| "off"` | `"auto"` | Content-Digest handling. |
| `components` | `CoveredComponent[]` | profile floor | Additional or explicit covered components. |

The request-bound floor always covers `@scheme`, `@authority`, `@method`, `@path`, and `@query`; `@query` has the value `?` when the request has no query. Non-empty content requires `Content-Digest`; whenever `Content-Digest` or `Content-Type` is present, it must be covered, and a received `Content-Digest` must be verified.

### Verification policy

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `principal` | `"direct" \| "delegated" \| "either"` | `"either"` | `direct` rejects delegated callers; delegation-enabled modes also accept the principal directly. |
| `supportedChains` | `number[]` | all configured verifiers | Reject otherwise-valid identities with `unsupported_chain`. |
| `authority` | `{ audience, permissions, maxDepth? }` | none | Resource-defined authority required from delegated callers and advertised in challenges: a canonical HTTPS `audience` and 1 to 32 distinct permission tokens. |
| `maxValiditySec` | `number` | `300` | Maximum accepted signature validity window. |
| `clockSkewSec` | `number` | `30` | Allowed clock uncertainty in seconds. |
| `replayable` | `boolean` | `false` | Whether nonce-less signatures are accepted. |
| `additionalRequestBoundComponents` | `CoveredComponent[]` | none | Unconditional coverage requirements added to request-bound and class-bound policies. |
| `requiredCoveredHeadersWhenPresent` | `CoveredComponent[]` | none | Request headers that must be covered whenever they are present. |
| `classBoundPolicies` | `CoveredComponent[] \| CoveredComponent[][]` | disabled | Accepted class-bound component policies. |
| `delegation` | `DelegationPolicy` | disabled | Delegation, permissions, proof-cache, and revocation policy. |

## Nonce stores

Non-replayable verification requires an atomic consume operation:

```ts
interface NonceStore {
  consume(key: string, ttlSeconds: number): Promise<boolean>
}
```

It must return `true` exactly once for a new key and `false` for every reuse until the TTL expires.
All verifier instances must share that atomic nonce namespace. A retry uses
a fresh nonce; operation deduplication separately requires a signed
idempotency identifier and application enforcement.

Replayable requests require a signer-triggered invalidation mechanism through
`replayableNotBefore` or `replayableInvalidated`. The latter receives `keyid`
and `signatureBase`; fingerprint those values, since multiple valid signatures
can authenticate the same base. An Ethereum signer's invalidation endpoint
must verify a direct Request-Bound, Non-Replayable signature before changing
state (`principal: "direct"`, `replayable: false`, `classBoundPolicies: []`).
A registered delegate uses its own Request-Bound, Non-Replayable delegated
signature, with its grant and route restrictions still enforced.

Applications must require coverage of every component that affects
authorization or interpretation, using `additionalRequestBoundComponents`
and `requiredCoveredHeadersWhenPresent` for their route contracts. Prevent
shared caches from reusing private authenticated responses, for example with
`Cache-Control: private, no-store`; HTTP's `Authorization` cache restrictions
do not apply automatically to the signature fields. Clients must authorize
the operation before signing it. HTTP authentication does not authorize
onchain spending or require a separate server session record.

## Integration metadata and approval patterns

`formatDiscoveryDocument` and `parseDiscoveryDocument` implement the optional,
advisory `/.well-known/erc8128` contract. `ERC8128` challenges carry account
and ERC-8395 authority parameters; `Accept-Signature` provides exact component
coverage for a retry. Runtime challenges override discovery, and verification
never fetches discovery.

Delegated `Accept-Signature` members advertise registered algorithms with
`alg`. Pass the existing grant's `delegateProfile` to
`selectAcceptSignatureRetryOptions` to select a matching hint. An algorithm
advertisement cannot change the key or profile authorized by a grant.

ERC-8395 permissions are RFC 9651 Tokens defined by the Audience that grants
them. Discovery maps each token the publishing origin supports directly to an
untrusted human-readable description. Its optional `payment_challenges` member
only advertises that complementary payment challenges may occur;
authentication and payment remain independent requirements.

## Documentation

Full guides, API reference, protocol details, and the CLI are available in the [ERC-8128 documentation](https://docs.slice.so/erc8128).

## License

MIT

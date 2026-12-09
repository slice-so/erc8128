# @slicekit/erc8128

Sign and verify HTTP requests with Ethereum accounts using ERC-8128. The
package implements the base profile and its ERC-8395 delegated-authentication
extension on top of RFC 9421, RFC 9530, and RFC 9651.

## Features

- **Fetch-native** — Works with standard `Request`, `Response`, and `fetch` APIs in browsers, workers, Node.js, Bun, and Deno.
- **Secure defaults** — Request-bound, non-replayable signatures with a generated nonce and a 60-second validity window.
- **Universal accounts** — Supports EOAs, deployed ERC-1271 accounts, and counterfactual ERC-6492 accounts.
- **Delegated principals** — Supports recursive, attenuated EIP-712 delegation chains with per-audience scope, validity, and revocation constraints.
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
  createUniversalAccountVerifier,
  createVerifierClient,
  ERC1271_ABI
} from "@slicekit/erc8128"
import { createPublicClient, http } from "viem"
import { mainnet } from "viem/chains"

const publicClient = createPublicClient({
  chain: mainnet,
  transport: http()
})

const verifier = createVerifierClient({
  nonceStore: new BoundedMemoryNonceStore(),
  defaults: { supportedChains: [mainnet.id] }, // only the chain the client reads
  // The account's code first: ERC-1271 wherever there is some, the key only where there is none
  verifyMessage: createUniversalAccountVerifier({
    getCode: ({ address }) => publicClient.getCode({ address }),
    verifySmartAccount: async ({ accountType, address, digest, signature }) =>
      accountType === "counterfactual"
        ? publicClient.verifyHash({ address, hash: digest, signature }) // ERC-6492
        : (await publicClient.readContract({
            address,
            abi: ERC1271_ABI,
            functionName: "isValidSignature",
            args: [digest, signature]
          })) === "0x1626ba7e"
  })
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
  contentDigest: "auto",
  preferReplayable: true,
  serverConfigs: { "https://api.example.com": discoveryDocument }
})

await client.signRequest(input, init, options)
await client.fetch(input, init, options)
await client.fetch(input, init, { replayable: false })
client.setServerConfig(origin, discoveryDocument)
```

By default every request is signed with a nonce. With `preferReplayable`, a
request is signed nonce-less where the origin's discovery document
(`serverConfigs` or `setServerConfig`) gives its route `nonce: "optional"` or
`"unsupported"`, and on an origin without a document, where it is then valid
for at most 60 seconds; a route the document gives `nonce: "required"`, or no
`nonce` member, gets a nonce. A route marked `nonce: "unsupported"` takes
nonce-less signatures only, so a request that does not ask for a nonce is
signed without one there, with or without the preference. Per call,
`replayable: false` forces a nonce, and `replayable: true` (like `nonce: null`)
omits it unless the document requires one.

`fetch` and `signedFetch` resend a request signed nonce-less by the preference
once when the verifier answers 401 and its `ERC8128` challenge names
`nonce_required`, or, with no reason, when every `Accept-Signature` member for the request's tag
requires a nonce. The resend signs the same method, URL, headers and body again
from the caller's options, with a generated nonce and, unless the caller set
them, new `created` and `expires`. An explicit nonce-less request, a request
that carried a nonce and a client without the preference are never resent,
and `signRequest` sends nothing: a caller that sends its own signed request
can test the response with `isNonceRequiredRefusal(response, signedRequest)`.
Browsers read the challenge only when the verifier exposes `WWW-Authenticate`
or `Accept-Signature`.

### `createVerifierClient(config)`

Creates a reusable verifier with bound cryptographic and replay-protection dependencies.

```ts
const verifier = createVerifierClient({
  verifyMessage,
  verifyDigest,
  nonceStore,
  defaults: {
    maxValiditySec: 120,
    nonce: "required"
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
  audienceScopes: [
    { audience: "https://api.example.com", scopes: ["orders:read"] }
  ],
  id,
  epoch: 0,
  validUntil,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 0,
  delegateProfile: "erc8128",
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

The delegated client takes the same signing options and resends a refused
request the same way.

ERC-8395's canonical registry address and runtime code hash are still
unassigned. This package pins the Slice reference-deployment candidate and
must not present that candidate deployment as final until those values are
assigned.

`formatDelegationAuthorization(typedData)` formats a prepared grant for signing
review, including the intent summary and grouped fields used by Slice ID. It
lists each Audience but not its scope tokens, which mean only what their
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
callback, and may require scopes. HTTP loopback audiences are rejected by
default; local development must opt in at grant creation and at the parsing,
signing, or verification boundary that consumes the grant. Deterministic
EIP-712 hashing and CBOR serialization are independent of that runtime
transport policy.

Delegates use `erc8128` for an Ethereum Account, verified as ERC-8128
verifies one, `ecdsa-p256-sha256` for a canonical public P-256 JWK, or
`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` for a canonical public ML-DSA JWK (RFC 9964's `AKP` key: `alg`, `kty`, `pub`, in that order).
Registered delegates sign HTTP signature bases directly using their algorithm
and are identified by their JWK Thumbprint URI. ML-DSA is a JWS algorithm, so
its requests omit `alg`. Their child grants sign the 66-byte EIP-712 input
`0x1901 || domainSeparator || hashStruct`. Ethereum grant proofs sign its
digest. ERC-8395 allows any IANA-registered asymmetric algorithm, Ed25519
included; this package implements P-256 and ML-DSA, and other registered
algorithms are rejected as unsupported.

`createMlDsaDelegateSigner({ seed, delegateProfile })` makes an ML-DSA
delegate from its 32-byte seed (`ML-DSA-44` by default). ML-DSA uses
WebCrypto where the runtime implements it (Node, Bun, and Cloudflare Workers
with the `webcrypto_modern_algorithms` compatibility flag) and otherwise
`@noble/post-quantum`, loaded only then.

A browser without WebCrypto's ML-DSA signs in JavaScript, 7 to 10 ms a
request on a fast laptop and several times that on a slow phone. Pass
`worker` to sign off the page's main thread, in a module worker that calls
`serveMlDsaSigner()`:

```ts
// ml-dsa-worker.ts
import { serveMlDsaSigner } from "@slicekit/erc8128"
serveMlDsaSigner()

// The page
const signer = await createMlDsaDelegateSigner(await generateMlDsaSigningKey(), {
  worker: () =>
    new Worker(new URL("./ml-dsa-worker.ts", import.meta.url), { type: "module" })
})
```

Where WebCrypto has ML-DSA, the key signs there, a seed kept from before
included, and the worker never starts. Signers given the same `worker`
function share one worker, started on the first signature and again after it
fails.

Post-quantum keys make delegated requests large. An ML-DSA-44 delegate adds
about 5 KB of headers over a P-256 one (its key in the grant, its signature on
the request), and a grant a post-quantum account signs carries that account's
large signature: a Slice ID session of such an account sends about 17 to 19 KB
of signature headers, and Slice ID's profile admits up to 80 KiB of
`ERC-8128-Delegation` beside the request's signature. This library bounds each
link to 64 KiB and a chain to its depth limit, not the field as a whole. A
verifier's HTTP server must admit these headers, so raise its limit where it
is lower: Node.js accepts 16 KiB of request headers by default
(`--max-http-header-size`, or `maxHeaderSize` on its server), and nginx and
Apache 8 KB a header field (`large_client_header_buffers`,
`LimitRequestFieldSize`). Cloudflare Workers accept 128 KB.

Each `audienceScopes` entry grants its tokens only at its `audience`; the
entries' audiences are the grant's Audiences, and an entry may hold no tokens.
`getAudienceScopes(grant.audienceScopes, origin)` returns one origin's tokens,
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
link's Delegate ID, and each link's received CBOR size. A field is decoded
once per instance: every candidate, and every later request that sends the
same field value, receives the same frozen resolution object (the instance
keeps the 256 values used last, up to 4 MiB of them), so the callback can
memoize its result by identity. It must perform no I/O.

## Options

### Signing options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `binding` | `"request-bound" \| "class-bound"` | `"request-bound"` | Select the component coverage posture. |
| `nonce` | `string \| function \| null` | generated | A nonce makes the request non-replayable; `null` deliberately omits it, like `replayable: true`. |
| `replayable` | `boolean` | none | `false` signs with a nonce (generated unless `nonce` gives one) even when the client prefers nonce-less; `true` omits it. Contradicting `nonce` in the same options throws `INVALID_OPTIONS`; a per-call value overrides the client's. |
| `ttlSeconds` | `number` | `60` | Maximum interval between `created` and `expires`. |
| `created` / `expires` | `number` | current time / TTL | Explicit Unix timestamps. |
| `label` | `string` | `"request"` | HTTP Message Signature label. |
| `contentDigest` | `"auto" \| "recompute" \| "require" \| "off"` | `"auto"` | Content-Digest handling. |
| `components` | `CoveredComponent[]` | profile floor | Additional or explicit covered components. |

The request-bound floor always covers `@scheme`, `@authority`, `@method`, `@path`, and `@query`; `@query` has the value `?` when the request has no query. Non-empty content requires `Content-Digest`; whenever `Content-Digest` or `Content-Type` is present, it must be covered, and a received `Content-Digest` must be verified.

### Verification policy

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `disableDelegatedSignatures` | `boolean` | `false` | `true` refuses delegated callers (`unsupported_delegation`), leaving the principal's own signature. Otherwise both are accepted: ERC-8395 requires the principal's own signature wherever a delegated one is. |
| `supportedChains` | `number[]` | all configured verifiers | Reject otherwise-valid identities with `unsupported_chain`. |
| `authority` | `{ audience?, scopes?, maxGrantValiditySec? }` | none | Resource-defined authority required from delegated callers and advertised in challenges: a canonical HTTPS `audience` and 1 to 32 distinct scope tokens, which the grant must hold at the request's origin. |
| `maxDelegationDepth` | `number` | `delegation.maxChainDepth` | The route's maximum delegation links, below the deployment's. |
| `maxValiditySec` | `number` | `300` | Maximum accepted signature validity window. A longer one is refused with `request_validity_too_long`, whose challenge states the maximum as `max_validity`. |
| `clockSkewSec` | `number` | `30` | Allowed clock uncertainty in seconds. |
| `nonce` | `"required" \| "optional" \| "unsupported"` | `"required"` | Whether a signature for the route carries a nonce, as discovery's `nonce` member states it. `"required"` refuses a nonce-less signature with `nonce_required`. `"optional"` accepts both: a nonce-less one valid for at most 60 seconds needs no invalidation, a longer one needs `replayableNotBefore` or `replayableInvalidated`. `"unsupported"` accepts nonce-less signatures only: one that carries a nonce is refused with `nonce_not_supported`, and the route needs no nonce store. |
| `additionalRequestBoundComponents` | `CoveredComponent[]` | none | Unconditional coverage requirements added to request-bound and class-bound policies. |
| `requiredCoveredHeadersWhenPresent` | `CoveredComponent[]` | none | Request headers that must be covered whenever they are present. |
| `contentDigest` | `"required" \| "request-body"` | `"request-body"` | `"required"` requires a covered `Content-Digest` on every request, bodiless ones included; otherwise only on requests with content. |
| `classBoundPolicies` | `CoveredComponent[][]` | `[]` | Component sets a class-bound signature may cover, each with `@authority` added; `[]` accepts request-bound signatures only. |
| `delegation` | `DelegationPolicy` | disabled | Delegation, scopes, proof-cache, and revocation policy. |

## Nonce stores

Accepting a signature that carries a nonce requires an atomic consume operation:

```ts
interface NonceStore {
  consume(key: string, ttlSeconds: number): Promise<boolean>
}
```

It must return `true` exactly once for a new key and `false` for every reuse until the TTL expires.
All verifier instances must share that atomic nonce namespace. A verifier whose
every route is `nonce: "unsupported"` passes no `nonceStore`. A retry uses
a fresh nonce; operation deduplication separately requires a signed
idempotency identifier and application enforcement. A signer client that
prefers nonce-less requests resends one refused for lacking a nonce once,
signed again with a nonce (see `createSignerClient`). `verifyRequest` refuses
such a request before checking its signature; a verifier must send these
reasons before any handler runs, so the resend cannot perform the operation
twice.

A replayable request valid for at most 60 seconds
(`SHORT_REPLAYABLE_MAX_VALIDITY_SEC`) is invalidated by expiration alone: the
verifier reads no nonce or invalidation state for it, and repeats of it within
its window are accepted. A longer replayable request requires a
signer-triggered invalidation mechanism through `replayableNotBefore` or
`replayableInvalidated`: without one it fails with
`request_validity_too_long` before any signature check, and once invalidated
it fails with `signature_invalidated`. `replayableNotBefore` receives the
`keyid` and returns the timestamp below which that key's signatures are
invalidated. `replayableInvalidated` receives `keyid` and `messageHash`, the
hash `H` of the signed message (`getMessageHash(signatureBase)`), which covers
every signature encoding that verifies over that message.

The signer triggers either mechanism at the invalidation endpoint, which
discovery names `invalidation_endpoint`: a `POST` whose JSON content has
a single member, `not_before` (Unix seconds) or `message_hash`, authenticated
by a Request-Bound signature, affecting only signatures with that signature's
`keyid`. Verify the request with `classBoundPolicies: []`, then pass the
result and the content to `applyInvalidationRequest` with your
`raiseNotBefore` and `invalidate` writes: it answers 200 once the
invalidation is recorded, 400 for content that does not conform and 422 for a
mechanism you do not implement. A delegate invalidates its own signatures
with a Request-Bound delegated signature, and the endpoint requires no scope
from it.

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

`route_policies` keys, used by `matchRoutePolicy`, take four forms:

| Key | Matches |
| --- | --- |
| `/v1/products` | That pathname exactly |
| `/v1/slicers/{id}/orders` | One non-empty path segment per `{name}`; names are `[A-Za-z0-9_]{1,64}`, the whole segment, not repeated |
| `/v1/admin/*` | Every pathname that starts with `/v1/admin/`; no `{name}` segments |
| `default` | Every other pathname |

An exact key wins, then the matching template with the most literal segments
(on a tie, the leftmost literal: `/a/{id}` before `/{id}/b`), then the longest
prefix, then `default`. Literals compare case-sensitively against the
percent-encoded pathname. A key that wins without a policy for the request's
method gives no policy; lower tiers are not consulted. A document with two
templates of the same shape, such as `/a/{x}` and `/a/{y}`, does not parse.

`reduceDiscoveryDocumentForSigning(document)` keeps only what changes how a
request is signed: `max_validity_sec`, `invalidation_endpoint`, and per route
`methods`, `nonce`, `max_validity_sec`, `required_components`,
`required_components_when_present`, `content_digest` and `max_depth`. It drops
names, links, chains, scopes, route authority and `delegation`, so a signer
given the result applies the default delegation depth of 4. Keys are sorted,
so the same service reduces to the same document in every environment, ready
to bundle as a signer's `serverConfigs` entry.

Signers never fetch discovery, so a client that prefers nonce-less requests
learns a route is single-use from its refusal unless it is told first. A
service with an SDK tells it in one of two ways: the SDK exports the signing
document, generated from the service's routes when the SDK is built (not
fetched from a deployed origin), for apps to pass once as `serverConfigs`; or
the SDK's functions take the app's signer and pass `replayable: false` on
calls to single-use routes, which also covers a requirement that depends on
the query or the body. A document that falls behind on which routes are
single-use costs at most one refused request or one unneeded nonce; a route
that since requires other components, a body digest or a shorter validity
refuses requests signed from it, and no retry corrects that.

Delegated `Accept-Signature` members advertise HTTP Signature Algorithms
with `alg`; ML-DSA, which `alg` can't name, signs under the delegated member
without one. Pass the existing grant's `delegateProfile` to
`selectAcceptSignatureRetryOptions` to select a matching hint. An algorithm
advertisement cannot change the key or profile authorized by a grant.

ERC-8395 scopes are RFC 9651 Tokens defined by the Audience that grants
them. Discovery maps each token the publishing origin supports directly to an
untrusted human-readable description.

## Documentation

Full guides, API reference, protocol details, and the CLI are available in the [ERC-8128 documentation](https://docs.slice.so/erc8128).

## Development

The library and its CLI (`cli/`) each install on their own.

```bash
bun install
(cd cli && bun install)
bun run build
bun run type-check
bun run test
```

## License

MIT

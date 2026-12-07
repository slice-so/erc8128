# @slicekit/erc8128

## 0.5.1

### Patch Changes

- Depends on viem 2.58.10 or later.

## 0.5.0

### Minor Changes

- A direct verification's result carries the principal's `signature` and the
  `signatureBase` it signed, so an application can tell which of an account's
  keys signed. Slice ID's direct `SliceIdPrincipal` carries them as `proof`:
  the EIP-191 digest of the signature base and the signature.

  The ID registry takes the account's own signature wherever it takes the
  account's sessions, Slice ID's own routes included: its passkeys and their
  approvals, recovery, its sessions (ending any of them), stops, target,
  display currency and the wallet relay. A Slice account's own signature is
  any of its passkeys' the registry holds. Stops and targets are judged by the
  passkey that signed the request, as by the one that signed a session's
  grant. At an account's routes a smart account's
  ERC-1271 signature is checked.
- Grant ERC-8395 scopes per Audience. `Delegation.audienceScopes`, a
  non-empty list of `AudienceScope` entries (`{ audience, scopes }`),
  replaces the separate `audiences` and `permissions` arrays, and the EIP-712
  type nests the matching `AudienceScope` struct
  (`Delegation(…,AudienceScope[] audienceScopes,…)AudienceScope(string audience,string[] scopes)`).
  Tokens apply only at their entry's audience: attenuation compares each child
  entry with the parent's entry for the same audience, verifiers check route
  scopes at the request origin, `ResolvedDelegationChain.effectiveAudienceScopes`
  replaces `effectivePermissions` with the leaf's entries, and
  `getAudienceScopes(entries, origin)` reads one origin's tokens.
  `buildDelegationGrant` takes `audienceScopes` and emits them in canonical
  order. Clear signing lists each service (`audienceScopes.[].audience`)
  and states that permission details are not displayed;
  `formatDelegationAuthorization` returns that notice as `scopeDetails`.

  The grant-proof helper moves to `0x1414dC8A04a403aa24794e515d9b5F25ed83b44e`, so
  every grant digest and signature changes. `MAX_DELEGATION_SCOPE_TOKENS` bounds
  tokens across a grant's entries.

  Challenges and discovery route policies accept at most 32 authority
  scopes (`MAX_AUTHORITY_SCOPES`) and only canonical audiences; a
  malformed authority parameter drops just the authority metadata. A verifier
  without scope support refuses only grants holding tokens at the request
  origin. More links than the configured depth fail with
  `delegation_chain_too_long` before decoding; depths above
  `MAX_DELEGATION_CHAIN_DEPTH` (32) are invalid policies. Verification parses,
  validates and hashes each link once per request, caches imported P-256 keys,
  and no longer re-resolves chains in the delegated signer.
- Align ERC-8128 discovery, challenge, and Slice ID scope contracts with the
  initial agent-commerce release.
- Wherever a delegated signature is accepted, the principal's own is too, as
  ERC-8395 requires. `disableDelegatedSignatures: true` (verify policies, Slice
  ID verifiers, `withAuth`, `sliceIdAuth`, route options and route policy
  declarations) keeps a route to the principal's own signature.

  `@slicekit/erc8128`:

  - `RoutePolicy.contentDigest` takes discovery's values, `"required"` or
    `"request-body"` (the baseline); signing modes are sign options.
  - `classBoundPolicies` is a list of component lists, such as
    `[["@authority"]]`.
  - A request without a nonce at a route that requires one is refused with
    `nonce_required`, direct or delegated; `replayable_not_allowed` is a
    replayable signature an invalidation policy refuses.
  - `maxValiditySec` and `maxNonceWindowSec` are at least 60 seconds: every
    route accepts validity windows up to 60 seconds (ERC-8128 §3.3.2). A policy
    below that is invalid (`signature_verification_unavailable`).
  - `maxAccountVerificationCalls` defaults to 2 plus the candidate's own
    delegation-chain depth.
  - `DelegationPolicy.validateChain` may return `delegation_too_large`.

  `@slicekit/id-primitives`:

  - The Slice ID profile's refusals carry ERC-8395's codes:
    `delegation_too_large` (400) past its 8 KiB field or proof sizes, and
    `grant_validity_too_long` for a grant over 30 days, before its proofs are
    checked.
  - `normalizeSliceIdPostureComponents` drops baseline components a posture
    names again (`@method`, `content-type`, the delegation field);
    `@signature-params` throws.
  - `createVerifier` throws for `routePolicy` validity limits below 60
    seconds. Its `routePolicy` type leaves out `delegation` and
    `disableDelegatedSignatures`, which the verifier sets itself.

  The ID registry's single-use routes answer a request without a nonce with
  `nonce_required`, and every route takes requests valid for 60 seconds at
  most, as its document says.
- Discovery route policies say `replayable: "allowed"` when a route accepts
  nonce-less signatures, replacing `replay: "either"`; a route requiring a nonce
  omits the member instead of saying `replay: "non-replayable"`.
  `formatDiscoveryDocument` emits only `replayable: "allowed"`,
  `parseDiscoveryDocument` refuses any other value and ignores the former
  `replay` member, and `DiscoveryRoutePolicy.replayable` replaces `replay`.
- Consolidate Commerce HTTP scopes into seven read/write domains while keeping
  automation operation identifiers and wallet policies separate. Old operation-level
  HTTP grants are not promoted to domain authority; reconnect to approve new scopes.
  Group customer checkouts with Orders and use user-facing View/action descriptions.

  Support up to 128 delegation scopes through validation, CBOR, challenges and
  discovery. Slice ID retains 64-byte tokens and a 4 KiB total scope budget;
  existing delegation link and field byte limits remain enforced.
- Signatures, the `Signature-Input` and `Signature` fields, Delegation Links and
  the `ERC-8128-Delegation` field no longer have a maximum size, as ERC-8128 and
  ERC-8395 now set none; `maximumDelegationGrantSignatureBytes` is removed.
- Discovery route keys take `{name}` segments, each matching one non-empty path
  segment: `/v1/slicers/{id}/orders`. A request takes the exact key first, then
  the matching template with the most literal segments (on a tie, the leftmost
  literal), then the longest `/*` prefix, then `default`. A key that wins
  without a policy for the request's method gives no policy. A route key with
  braces that is not a valid template, a `/*` prefix with braces, or two
  templates of the same shape (`/a/{x}` and `/a/{y}`) now make the whole
  document fail to parse, and `formatDiscoveryDocument` throws on them.

  `reduceDiscoveryDocumentForSigning(document)` keeps only the members that
  change how a request is signed, drops `delegation`, sorts keys, and throws
  when the result does not parse back, so the same service reduces to the same
  document in every environment.

  `buildAcceptSignatureHeader` no longer lists `erc-8128-delegation` twice in a
  delegated member when the policy already requires it; such a header did not
  parse.
- An ERC-8395 grant's access tokens are scopes, with the meaning of an OAuth
  scope; "permission" names only an on-chain wallet permission. Tokens such as
  `base`, `orders:read` and `wallet:permissions:read` keep their values.

  `@slicekit/erc8128`:

  - The signed type is
    `Delegation(…,AudienceScope[] audienceScopes,…)AudienceScope(string audience,string[] scopes)`,
    verified by the grant-proof helper at
    `0x1414dC8A04a403aa24794e515d9b5F25ed83b44e`.
  - A policy's `authority.scopes` is the one list of tokens a delegate needs,
    and the challenge advertises it as `scope="a b"`, parsed into
    `Erc8128Challenge.scopes`. `scopesSupported` declares scope support.
  - A missing token is `insufficient_scope` (RFC 6750's code), an unsupported
    one `unsupported_scopes`.
  - Discovery documents describe tokens under `scopes`, and route policies name
    them there too.

  `@slicekit/id-primitives`: `normalizeSliceIdScopes`, `hasAllSliceIdScopes`
  and `sliceIdScopeValues`; `requiredScopes` on `createVerifier` and
  `withAuth`; a verified delegate's `scopes`.

  `@slicekit/id`: `requiredScopes` on `createSliceIdServer().protect` and
  `sliceIdAuth`.

  `@slicekit/commerce` names its catalog the same way:
  `commerceScopeDescriptions`, `commerceScopeValues`,
  `getCommerceOperationScope`, `getCommerceScopeOperations`,
  `getCommerceScopeGroups` (each group lists its `scopes`),
  `accountShippingReadScope` and `accountShippingSaveScope`.
- Add native Slice ID login, account management and embedded funding components,
  optional Wagmi wallet selection, prewarmed ceremonies, account labels, and safer
  recovery/onboarding lifecycles. Share the commerce price-feed quote window.

  Migration: `SliceIdProvider` is Wagmi-independent. Wagmi apps can use
  `SliceIdWagmiProvider` or pass `useSliceIdWagmi()` as `connection`. Import Wagmi
  permission hooks and `SliceIdAccountDialog` from `@slicekit/id/react/wagmi`.
  Install the optional Coinbase Wallet and WalletConnect peers when using their
  connectors.

  Remove `logo_uri` from ERC-8128 resource metadata. App artwork uses connector
  `appIcon` or origin HTML metadata instead. Account prediction
  (`predictSliceWalletKernelAccountAddress`) now requires the account's
  `recoveryGuardians`, or `null` for an account created with its passkey alone.
- `DelegationPolicy.validateChain` receives the request's
  `DelegationFieldResolution` instead of the bare `DelegationChain`: the decoded
  chain with its effective authority, grant digests and revocation contexts,
  each link's Delegate ID and, in the new `linkSizes`, each link's received CBOR
  size. Every signature candidate of one request receives the same object, so a
  policy can memoize its checks by identity. `DelegationFieldResolution` and
  `ResolvedDelegationChain` are exported.

  Migration: read the chain from `resolution.chain.chain`.

  The Slice ID verifier profiles that resolution once per request instead of
  encoding, resolving and hashing the delegation again for every candidate.
  `parseSliceIdDelegationResolution` and `assertSliceIdReceivedDelegationBudget`
  apply the Slice ID profile and proof budget to a resolved field.
- A Replayable signature valid for at most 60 seconds is invalidated by
  expiration alone (ERC-8128 §5.2). With `replayable: true`, a verifier accepts
  one without `replayableNotBefore` or `replayableInvalidated`, never consults
  them for it, and reads no nonce state, so repeats within its window are
  accepted. A longer Replayable signature still needs one of those hooks; without
  them it now fails with `request_validity_too_long`, before any signature check,
  instead of `replayable_not_allowed`. `SHORT_REPLAYABLE_MAX_VALIDITY_SEC` (60)
  names the bound.

  Signers keep a Replayable posture within 60 seconds when the destination
  offers no early invalidation: `resolvePosture` and the delegated signer client
  cap the window when a discovery document has no `invalidation_endpoint`, and
  `resolveAuthorizedPosture` caps it when `invalidationAvailable` is false
  instead of falling back to a nonce.
- The signer chooses each request's replay posture and the route decides what it
  accepts, as ERC-8128 and ERC-8395 specify. A grant carries no replay
  requirement.

  `@slicekit/erc8128`, verifying:

  - A route policy's `nonce` (`NoncePolicy`: `"required"`, `"optional"` or
    `"unsupported"`, default `"required"`) replaces `replayable`, as discovery
    names it: `"required"` for `replayable: false`, `"optional"` for
    `replayable: true`. `"unsupported"` accepts nonce-less signatures only: a
    signature that carries a nonce is refused with `nonce_not_supported`, and
    the route keeps no replay state. `acceptsReplayable(policy)` tells whether a
    policy takes a nonce-less signature. `nonceStore` is optional in
    `verifyRequest` and `createVerifierClient`, for a verifier whose every route
    is `"unsupported"`.
  - `nonce_required` is the one refusal for a missing nonce;
    `replayable_not_allowed` and `delegation_nonce_required` are gone. An
    invalidated Replayable signature fails with `signature_invalidated`, and
    invalidation state that does not read as a timestamp or a Boolean with
    `signature_verification_unavailable`.
  - `replayableInvalidated` receives `{ keyid, messageHash }`, the hash `H` of
    the signed message, which `getMessageHash(signatureBase)` computes.
  - `applyInvalidationRequest` applies the request ERC-8128 §5.2.1 defines for
    the invalidation endpoint: JSON content whose single member is `not_before` or
    `message_hash`, authenticated by a Request-Bound signature and affecting
    that signature's `keyid` alone. It calls the `raiseNotBefore` or
    `invalidate` you pass and answers 200, 400 or 422.
    `parseInvalidationRequestContent` reads the content on its own.
  - `maxValiditySec` and `maxNonceWindowSec` take any positive value. A
    `request_validity_too_long` failure carries `maxValiditySec`, the longest
    window the route accepts for that replay posture, and
    `formatErc8128ChallengeForPolicy(reason, policy, failure)` states it as
    `max_validity_sec`.
  - In an `ERC8128` challenge `max_validity_sec` is the request window
    (`Erc8128Challenge.maxValiditySeconds`) and `max_grant_validity_sec` the grant
    window (`maxGrantValiditySeconds`), which `authority.maxGrantValiditySec`
    sets.

  `@slicekit/erc8128`, discovery and signing:

  - A discovery route policy says `nonce: "required"`, `"optional"` or
    `"unsupported"`, replacing `replayable: "allowed"`. `formatDiscoveryDocument`
    writes it for every route, and `parseDiscoveryDocument` refuses any other
    value. `payment_challenges` and `paymentChallenges` are gone.
  - A signer client signs without a nonce on a route its document marks
    `"unsupported"`, unless the call or the client asks for a nonce, and resends
    a refused nonce-less request only on `nonce_required`.

  `@slicekit/erc8128`, delegation:

  - The `Delegation` type has no `requireNonReplayable`: `buildDelegationGrant`
    does not take it, a link is a CBOR array of 12 elements (11 under a JWK
    issuer), and clear signing shows no single-use row.
    `ResolvedDelegationChain` has no `effectiveRequireNonReplayable`.
  - The grant-proof helper moves to
    `0x1414dC8A04a403aa24794e515d9b5F25ed83b44e`, so every grant digest and
    signature changes.

  `@slicekit/id-primitives` and `@slicekit/id`:

  - A verifier's route policy takes `nonce` in place of `replayable`:
    `createVerifier`'s `routePolicy.nonce` (default `"optional"`), the `nonce`
    option of `verifyRequest`, `withAuth`, `protect()` and `sliceIdAuth()`
    (`"required"` makes a route single-use), and a route-policy fragment's
    `nonce`. `applySliceIdRouteNonce(routePolicy, nonce)` replaces
    `applySliceIdRouteReplayable`. Signing options keep `replayable`.
  - A session summary's `posture` holds `requiredComponents` and
    `maxRequestValiditySeconds`. Sessions sign without a nonce unless the call
    (`replayable: false`) or the route's document asks for one.
  - Discovery documents built by a Slice ID server carry `nonce` on every route:
    `"required"` on a single-use one.
  - Grants signed before this change do not verify. Sign in again; stored
    authorizations and sessions that hold them are not read.

  `@slicekit/core`: `sliceApiDiscoveryDocument` is generated with the `nonce`
  member.
- Add the ERC-8128 `mode="eoa"` signature parameter. Signers set
  `accountMode: "eoa"` on their `EthHttpSigner`, or pass it per call, when their
  Account has no code; verifiers then accept a locally recovering signature
  without an account-code RPC and otherwise fall back to Universal Account
  verification. Fresh Slice ID delegate bootstrap requests now sign it.
  `createErc8128PrivateKeySigner` accepts `accountMode: "eoa"`, and the CLI adds
  `--account-mode eoa`.

  Migration: remove route-level `accountVerification` from verify, challenge and
  discovery configuration, and stop passing `getAccountCode` to `verifyRequest`
  or `createVerifierClient`. The `unsupported_account` reason, the challenge
  `account` parameter and discovery `account_verification` are removed; parsers
  ignore them in older inputs.
- `SignOptions.replayable`: `false` signs with a nonce even when the client
  prefers nonce-less, and `true` omits it like `nonce: null`. Contradicting
  `nonce` in the same options throws `INVALID_OPTIONS`; a per-call value
  overrides the client's. `signRequest`, `signedFetch` and both signer clients
  honour it. Whenever a signer client's request takes a nonce, it uses the
  per-call `nonce`, else the client's, and generates one only when neither is
  given.

  A signer client with `preferReplayable` resends a request it signed nonce-less
  once, signed again with a nonce, when the verifier's 401 challenge names
  `nonce_required`, `replayable_not_allowed` or `delegation_nonce_required`, or,
  with no reason, when every `Accept-Signature` member for the request's tag
  requires a nonce. `isNonceRequiredRefusal(response, signedRequest)` makes the
  same decision for callers that send their own signed requests. An explicit
  nonce-less request, a request with a nonce and a client without the
  preference are never resent.

  Under a grant that requires Non-Replayable requests, a `preferReplayable`
  delegated client now signs with a nonce instead of throwing; an explicit
  nonce-less request still throws. A preference on an origin without a
  discovery document is valid for at most 60 seconds. The delegated client's
  `fetch` no longer consumes the body of a `Request` passed to it. On Bun,
  signing keeps the `Content-Type` a `FormData`, `URLSearchParams` or `Blob`
  body implies, and covers it.

  `parseErc8128Challenge` finds the `ERC8128` challenge in a `WWW-Authenticate`
  value that lists other challenges before it.

### Patch Changes

- `parseAcceptSignatureHeader` accepts the Request-Bound components in any order, each exactly once, as ERC-8128 §6 specifies; a retry still signs them in the advertised order.
- Grant proofs checked locally (`erc8128-eoa` and registered algorithms) are
  cached until the grant expires. `grantCacheTtlSec` bounds only root and
  `erc8128` results, which reflect the issuer's code and state (ERC-8395 §4.2).
- Keep action versions and canonical plan hashes tied to the portable Commerce
  registry, constrain the first-party Slice ID app's session composition to
  declared Commerce and ID scopes, and share sealing keyring limits with
  server configuration. Share the ERC-8128 scope-count limit with discovery
  parsing, without changing its existing bounds or behavior.

## 0.4.1
### Patch Changes



- First release of the ownership-refactor packages.
  
  - `@slicekit/abi`: new `@slicekit/abi/deployments` entry with chain ids,
    commerce and hook deployment facts, token addresses, wagmi contract configs,
    and hook-manifest lookups generated from canonical JSON inputs.
  - `@slicekit/commerce` (new): the shared commerce domain model — types, value
    sets, pricing math and formatting policy, currency/country rules, order
    status rules, metadata schemas, protocol constants, and the product category
    taxonomy (`@slicekit/commerce/categories`).
  - `@slicekit/wallet-primitives` (new, renamed from `@slicekit/wallet-protocol`):
    portable Slice Wallet protocol primitives — app permissions, root/permission
    authorization, factory validation, execution grants, chain manifests and
    policies — plus the Kernel v4 encoding under
    `@slicekit/wallet-primitives/kernel` (ABIs, deployment profiles, factory and
    proxy address derivation, install/nonce/permission encoding, install state,
    InstallPackages typed data). No ZeroDev dependencies.
  - `@slicekit/id-primitives` (new): Slice ID delegation parsing/verification and
    server-side primitives shared by the API and integrators.
  - `@slicekit/erc8128`: revocation registry constants consumed by the new
    packages.

## 0.4.0
### Minor Changes



- Align delegated authentication with the final draft schema and deterministic
  CBOR vectors, including issuer-chain revocation batching, permission policy,
  single-use request requirements, and the clean-break local registry deployment.


- Replace Slice ID certificates with chain-bound Registry authorizations and add
  presence-implies-coverage policy, exact signature-role tags, skew-safe nonce
  retention, atomic nonce-store adapters, and delegated-principal guidance.

### Patch Changes



- Preserve an explicit signature expiry unless a discovered or authorization limit applies, enforce the strict default client floor for `Accept-Signature` retries, and treat an empty `classBoundPolicies` list as disabling class-bound signatures.

# ERC-8128 Authorization Profile for MCP over HTTP

Status: Slice reference profile draft (G1).

This profile applies ERC-8128 to the MCP 2026-07-28 stateless HTTP transport.
It is an authorization profile, not an MCP capability-negotiation extension.

## Request policy

Every MCP POST is request-bound and non-replayable and carries a SHA-256
`Content-Digest` over the exact JSON-RPC bytes. The covered components are the
ERC-8128 request floor, `content-type`, `content-digest`,
`mcp-protocol-version`, `mcp-method`, and `mcp-name` when present. Delegated
requests also cover `erc-8128-delegation;sf`. Class-bound policies are not
accepted. The deployment enforces the global 300-second validity maximum;
Slice clients conventionally issue 60-second signatures.

The body `_meta` protocol version and JSON-RPC method/tool name must agree with
the signed headers. A disagreement is MCP `HeaderMismatch`; it must never cause
fallback to a legacy or weaker authentication path.

## Discovery and challenges

RFC 9728 protected-resource metadata may point to the same-origin
`/.well-known/erc8128` document. An unauthenticated protected resource returns
the credential challenges it supports, including an `ERC8128` challenge and an
`Accept-Signature` value derived from the same verification profile used by
enforcement. A Bearer challenge is present only when that resource also
supports OAuth. Clients may sign first or react to the challenge. A retry
always creates new `created`, `expires`, and `nonce` values and must preserve
or strengthen the advertised minimums.

Bearer credentials combined with any ERC-8128 signature field are an ambiguous
request and fail with HTTP 400. A malformed credential is handled only by its
selected adapter; servers must not downgrade or fall through.

## Delegation and operations

Direct principals retain their account authority. Delegated chains expose only
their effective signed permissions at the resource's origin, OAuth principals
expose live grant scopes, and automation signers expose their stored policy
operations. A handle names an object but never authorizes it; the server
re-evaluates the operation and object policy for every call.

## Threat model

- Replay is bounded by the signed digest, request-bound components, expiry, and
  atomic nonce consumption.
- Audience confusion is bounded by the covered authority and exact delegated
  audience.
- Downgrade is bounded by ambiguous-credential rejection, signed MCP routing
  headers, and non-weakening challenge retries.
- Verification-cost denial of service is bounded by Origin validation, per-IP
  limits, and a deployment-defined body cap before signature verification.
- Revocation reads fail closed. OAuth cache propagation is explicitly bounded
  to 60 seconds.

This is a reference profile, not the contract of Slice's current public MCP
deployment. The current endpoint is anonymous, rejects credential-bearing
requests, and uses its own stricter 64 KiB transport cap. Enabling this profile
there requires a later credentialed-MCP release and security review.

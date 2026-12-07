# @slicekit/erc8128-cli

## 0.1.1

### Patch Changes

- Depends on viem 2.58.10 or later.
- Updated dependencies:
  - @slicekit/erc8128@0.5.1

## 0.1.0

### Minor Changes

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

### Patch Changes

- Build and release the CLI against the `@slicekit/erc8128` version it ships
  with instead of `^0.4.1`, so `--account-mode eoa` and ERC-8395 delegation
  chains work in the published CLI. The signer carries the account mode.
  `erc8128 mcp --delegation-chain` reads per-audience grants
  (`audienceScopes`) and refuses to start unless the leaf grant names the
  server's origin; plain HTTP is accepted on every loopback host, not only
  `localhost`. `@modelcontextprotocol/core`, used only for types, is no longer
  installed with the CLI.
- Expose the native signed MCP stdio bridge with conformance header coverage and
  optional delegated credentials.
- Updated dependencies:
  - @slicekit/erc8128@0.5.0

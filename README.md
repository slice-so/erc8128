# @slicekit/erc8128

Sign and verify HTTP requests with Ethereum accounts using ERC-8128. The
package implements the base profile and its ERC-8395 delegated-authentication
extension on top of RFC 9421, RFC 9530, and RFC 9651.

## Installation

```sh
npm install @slicekit/erc8128 viem
```

## Quick start

Sign a request locally with a temporary account. This example uses viem
for the signer and sends no network request.

```ts
import { signRequest } from "@slicekit/erc8128"
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts"

const account = privateKeyToAccount(generatePrivateKey())
const request = await signRequest("https://api.example.com/orders", {
  chainId: 1,
  address: account.address,
  signMessage: (raw) => account.signMessage({ message: { raw } })
})
console.log(request.headers.get("Signature-Input"))
```

The [quickstart](https://docs.slice.so/erc8128/getting-started/quick-start)
verifies a signed request and rejects a replay. In production, all verifier
instances must share an atomic nonce store. Check resource access after
authentication.

See the [API reference](https://docs.slice.so/erc8128/api/exports),
[options and errors](https://docs.slice.so/erc8128/api/types),
[delegation guide](https://docs.slice.so/erc8128/guides/delegated-principals)
and [CLI](https://docs.slice.so/erc8128/cli).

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

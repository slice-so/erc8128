import type { CreateVerifierClientArgs, VerifierClient } from "./types"
import { verifyRequest } from "./verify"

/** Reuse a verifier and a nonce store across requests. A per-request policy overrides the corresponding defaults. */
export function createVerifierClient(
  args: CreateVerifierClientArgs
): VerifierClient {
  const { verifyMessage, verifyDigest, nonceStore, defaults } = args
  const base = defaults ?? {}

  const verifyRequestBound: VerifierClient["verifyRequest"] = async (args) => {
    const { request, policy, setHeaders } = args
    const merged = { ...base, ...policy }
    return verifyRequest({
      request,
      verifyMessage,
      ...(verifyDigest === undefined ? {} : { verifyDigest }),
      nonceStore,
      policy: merged,
      setHeaders
    })
  }

  return { verifyRequest: verifyRequestBound }
}

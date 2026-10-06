import { concatHex, keccak256 } from "viem"
import type { DelegationChain, DelegationRevocation } from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { parseKeyId } from "../keyId"

/**
 * Candidate reference deployment coordinates pinned by the Slice
 * implementation. Verifiers still fail closed on chains where this exact
 * runtime is not deployed.
 */
export const ERC8128_REVOCATION_REGISTRY_ADDRESS =
  "0xb2a9330825d6aabbf7cc7004bc0916291c3322ad" as const
export const ERC8128_REVOCATION_REGISTRY_RUNTIME_CODE_HASH =
  "0x5a93f9fbc9de24c9d2b5fe7e9fd81ac3b59a8bb6919977a844c24227b7d58804" as const

export const ERC8128_REVOCATION_ABI = [
  {
    type: "function",
    name: "currentEpoch",
    stateMutability: "view",
    inputs: [{ name: "issuer", type: "address" }],
    outputs: [{ name: "currentEpoch", type: "uint64" }]
  },
  {
    type: "function",
    name: "status",
    stateMutability: "view",
    inputs: [
      { name: "issuer", type: "address" },
      { name: "id", type: "bytes32" }
    ],
    outputs: [
      { name: "isRevoked", type: "bool" },
      { name: "epoch", type: "uint64" }
    ]
  },
  {
    type: "function",
    name: "eip712Domain",
    stateMutability: "view",
    inputs: [],
    outputs: [
      { name: "fields", type: "bytes1" },
      { name: "name", type: "string" },
      { name: "version", type: "string" },
      { name: "chainId", type: "uint256" },
      { name: "verifyingContract", type: "address" },
      { name: "salt", type: "bytes32" },
      { name: "extensions", type: "uint256[]" }
    ]
  },
  {
    type: "function",
    name: "revoke",
    stateMutability: "nonpayable",
    inputs: [{ name: "id", type: "bytes32" }],
    outputs: []
  },
  {
    type: "function",
    name: "revokeBySig",
    stateMutability: "nonpayable",
    inputs: [
      { name: "issuer", type: "address" },
      { name: "id", type: "bytes32" },
      { name: "sig", type: "bytes" }
    ],
    outputs: []
  },
  {
    type: "function",
    name: "advanceEpoch",
    stateMutability: "nonpayable",
    inputs: [],
    outputs: [{ name: "newEpoch", type: "uint64" }]
  },
  {
    type: "event",
    name: "Revoked",
    inputs: [
      { name: "issuer", type: "address", indexed: true },
      { name: "id", type: "bytes32", indexed: true }
    ]
  },
  {
    type: "event",
    name: "EpochAdvanced",
    inputs: [
      { name: "issuer", type: "address", indexed: true },
      { name: "newEpoch", type: "uint64", indexed: false }
    ]
  }
] as const

/**
 * Derive each grant's Ethereum registry namespace in root-to-leaf order. A JWK
 * child's handle hashes its signed `parentGrantHash`, the parent's digest in
 * the parent's own domain, never one recomputed for the Revocation Account's
 * chain.
 */
export function resolveDelegationRevocations(
  chain: DelegationChain
): DelegationRevocation[] {
  const result: DelegationRevocation[] = []
  for (const { grant } of chain.links) {
    const ethereumIssuer = parseKeyId(grant.issuer)
    const revocationAccount = ethereumIssuer ?? result.at(-1)?.revocationAccount
    if (revocationAccount === undefined) {
      throw new Erc8128Error(
        "PARSE_ERROR",
        "Delegation root must be an Ethereum Account."
      )
    }
    result.push({
      revocationAccount,
      registryHandle:
        ethereumIssuer === null
          ? keccak256(concatHex([grant.parentGrantHash, grant.id]))
          : grant.id
    })
  }
  return result
}

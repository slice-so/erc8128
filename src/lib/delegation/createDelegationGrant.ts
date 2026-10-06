import type {
  Delegation,
  DelegationAudiencePolicy,
  DelegationChain,
  DelegationGrantBuildArgs,
  DelegationLink,
  Hex,
  PreparedDelegationGrant,
  SignDelegationGrantArgs,
  UnsignedDelegationLink
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import { normalizeComponentIdentifier } from "../engine/componentIdentifier"
import { formatKeyId, parseKeyId } from "../keyId"
import { bytesToHex, hexToBytes, unixNow } from "../utilities"
import { getDelegateId } from "./delegateProfile"
import {
  encodeDelegationLink,
  formatDelegationField,
  getDelegationProofMessage,
  getDelegationTypedData,
  hashDelegationLink,
  parseDelegationField,
  serializeDelegationComponent,
  validateDelegationAudiences,
  validateDelegationStructure
} from "./delegationField"
import { MAX_DELEGATION_LINK_BYTES, ZERO_DELEGATION_PARENT } from "./limits"

/**
 * Absolute raw proof ceiling. The usable proof size is lower because the
 * complete deterministic-CBOR Delegation Link must fit within 8 KiB.
 */
export const maximumDelegationGrantSignatureBytes = MAX_DELEGATION_LINK_BYTES

export function buildDelegationGrant(
  args: DelegationGrantBuildArgs
): PreparedDelegationGrant {
  const id =
    args.id instanceof Uint8Array ? bytesToHex(args.id) : args.id.toLowerCase()
  const grant: Delegation = {
    issuer:
      typeof args.issuer === "string"
        ? args.issuer
        : formatKeyId(args.issuer.chainId, args.issuer.address),
    delegate:
      typeof args.delegate === "string"
        ? args.delegate
        : formatKeyId(args.delegate.chainId, args.delegate.address),
    // Canonical order (ERC-8395 Section 3.1): entries by Audience, then each
    // entry's distinct tokens; both are ASCII, so code-unit order is bytewise.
    audiencePermissions: args.audiencePermissions
      .map((entry) => ({
        audience: entry.audience,
        permissions: [...new Set(entry.permissions)].sort(compareAscii)
      }))
      .sort((left, right) => compareAscii(left.audience, right.audience)),
    id: id as Hex,
    epoch: args.epoch,
    validAfter: args.validAfter ?? unixNow(),
    validUntil: args.validUntil,
    maxRequestValiditySeconds: args.maxRequestValiditySeconds,
    remainingDelegations: args.remainingDelegations,
    delegateProfile: args.delegateProfile,
    requireNonReplayable: args.requireNonReplayable,
    requiredComponents: (args.requiredComponents ?? []).map((component) =>
      serializeDelegationComponent(normalizeComponentIdentifier(component))
    ),
    parentGrantHash: args.parentGrantHash ?? ZERO_DELEGATION_PARENT
  }
  const audiencePolicy = {
    allowLoopbackAudiences: args.allowLoopbackAudiences === true
  }
  validateDelegationStructure(grant)
  if (
    grant.parentGrantHash === ZERO_DELEGATION_PARENT &&
    parseKeyId(grant.issuer) === null
  ) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Delegation root must be an Ethereum Account."
    )
  }
  validateDelegationAudiences(grant, audiencePolicy)
  // A grant signed on its Revocation Account's chain carries no signing chain ID.
  const revocationChainId = (parseKeyId(grant.issuer) ?? args.revocationAccount)
    ?.chainId
  const link: UnsignedDelegationLink =
    args.signingChainId === undefined ||
    args.signingChainId === revocationChainId
      ? { grant }
      : { grant, signingChainId: args.signingChainId }
  const typedData = getDelegationTypedData(link, args.revocationAccount)
  return {
    ...link,
    digest: hashDelegationLink(link, args.revocationAccount),
    ...(args.revocationAccount === undefined
      ? {}
      : { revocationAccount: args.revocationAccount }),
    typedData
  }
}

function compareAscii(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0
}

export function completeDelegationGrant(
  prepared: PreparedDelegationGrant,
  signature: Hex | Uint8Array
): DelegationLink {
  validateDelegationStructure(prepared.grant)
  if (
    hashDelegationLink(prepared, prepared.revocationAccount) !== prepared.digest
  ) {
    throw new Erc8128Error("INVALID_OPTIONS", "Delegation digest changed.")
  }
  const bytes =
    signature instanceof Uint8Array ? signature : hexToBytes(signature)
  if (
    bytes.length === 0 ||
    bytes.length > maximumDelegationGrantSignatureBytes
  ) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Delegation signature has an unsupported size."
    )
  }
  const link: DelegationLink = {
    grant: prepared.grant,
    ...(prepared.signingChainId === undefined
      ? {}
      : { signingChainId: prepared.signingChainId }),
    signature: bytesToHex(bytes)
  }
  encodeDelegationLink(link, undefined, prepared.revocationAccount)
  return link
}

export async function signDelegationGrant(
  args: SignDelegationGrantArgs
): Promise<DelegationLink> {
  const { signer, ...grantArgs } = args
  const expectedIssuer =
    "delegateProfile" in signer
      ? getDelegateId(signer)
      : formatKeyId(signer.chainId, signer.address)
  const prepared = buildDelegationGrant(grantArgs)
  if (prepared.grant.issuer !== expectedIssuer) {
    throw new Erc8128Error(
      "INVALID_OPTIONS",
      "Delegation signer must match the issuer."
    )
  }
  return completeDelegationGrant(
    prepared,
    "delegateProfile" in signer
      ? await signer.sign(
          getDelegationProofMessage(prepared, prepared.revocationAccount)
        )
      : await signer.signTypedData(prepared.typedData)
  )
}

export function createDelegationChain(
  links: readonly DelegationLink[],
  audiencePolicy: DelegationAudiencePolicy = {}
): DelegationChain {
  const chain = { links: [...links] }
  return parseDelegationField(formatDelegationField(chain), audiencePolicy)
    .chain
}

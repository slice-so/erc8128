import type { Delegation, DelegationLink } from "../../types"

// Public fixture keys from ERC-8395; signatures use the verifier-bound draft domain.
export const p0Grant: Delegation = {
  issuer: "eip155:1:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf",
  delegate:
    '{"crv":"P-256","kty":"EC","x":"sBoXKnakYCyS0yQsuJfd4wJMdA3rshW0xrCq6Twikak","y":"6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I"}',
  audiences: ["https://api.example"],
  id: "0x3333333333333333333333333333333333333333333333333333333333333333",
  epoch: 7,
  validAfter: 1699999000,
  validUntil: 1700003600,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 2,
  delegateProfile: "ecdsa-p256-sha256",
  requireNonReplayable: true,
  requiredComponents: ["@authority"],
  permissions: ["resource:read"],
  parentGrantHash:
    "0x0000000000000000000000000000000000000000000000000000000000000000"
}
export const p0: DelegationLink = {
  grant: p0Grant,
  signature:
    "0x5dbcc1ea56a61f09221f382ad503ba7f12d81d70b595365305a35c81e823d6d97055bdfd76ae77af63b700c77348b78d7dab51e77797297a6bd5e040491ab73c1c"
}
export const q2Grant: Delegation = {
  issuer:
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:ts1eTI_oZYXecqXBULbizrUm9_vtL32WjRh2-lHeOZ8",
  delegate:
    '{"crv":"P-256","kty":"EC","x":"Ytl3nb7psFNAQnQtOrVMrcHSOJgPzpfbtN2dwdtvs5M","y":"rVrMvZHp2CRP8V13EWfO4KLtUfa752p42lQKag8JlX4"}',
  audiences: ["https://api.example"],
  id: "0x5555555555555555555555555555555555555555555555555555555555555555",
  epoch: 7,
  validAfter: 1699999000,
  validUntil: 1700003600,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 0,
  delegateProfile: "ecdsa-p256-sha256",
  requireNonReplayable: true,
  requiredComponents: ["@authority"],
  permissions: ["resource:read"],
  parentGrantHash:
    "0xceee10b0478d81f3180fa258a47f1692bf8219988ecf5d9c7ce827115d119a03"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0x6dffa55710cee05af55b053e2747296da770e27b05253b09c5957c3a0d58dd1d581a2d5230c1426ccbd3d86aa8f31f85d70fe184d6e9edc89069ca22e939f608"
}

import type { Delegation, DelegationLink } from "../../types"

// Fixed public fixtures from ERC-8395 revision 2319a918.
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
    "0x36cbad6b244e900e149580c199d6f0d515c561494ce889f3b49140f9087e6c686b672f0ad281405468f78fc6be4860de05aaec8aa7aa075e01d7e32514361cf91b"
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
    "0xef00076acbe2c4f22e3f0b2d91243831dd1cfeb929b9bfad5149ac6220314c26"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0x77847702ecb53af4e4a30ca0abed27aad913bf37e541d18a5b3fabb3669c05551e255f9570542b08aafd912a164cd96b925acfab20dffdb4537904f8eb3fe90a"
}

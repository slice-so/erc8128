import type { Delegation, DelegationLink } from "../../types"

// Public fixture keys from ERC-8395; signatures use the verifier-bound draft domain.
export const p0Grant: Delegation = {
  issuer: "eip155:1:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf",
  delegate:
    '{"crv":"P-256","kty":"EC","x":"sBoXKnakYCyS0yQsuJfd4wJMdA3rshW0xrCq6Twikak","y":"6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I"}',
  audienceScopes: [
    { audience: "https://api.example", scopes: ["resource:read"] }
  ],
  id: "0x3333333333333333333333333333333333333333333333333333333333333333",
  epoch: 7,
  validAfter: 1699999000,
  validUntil: 1700003600,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 2,
  delegateProfile: "ecdsa-p256-sha256",
  requireNonReplayable: true,
  requiredComponents: ["@authority"],
  parentGrantHash:
    "0x0000000000000000000000000000000000000000000000000000000000000000"
}
export const p0: DelegationLink = {
  grant: p0Grant,
  signature:
    "0xbda677fd8c04fbfa3e9a4066534423fa12b57d90299e1d89b4a48dfe024bb3b25c37b239db63f1cbe7d65e8d9660f01aecf888630961c4009461a3f34f4951721c"
}
export const q1Grant: Delegation = {
  issuer:
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:uhdbksqePVMcTx2Fvr5RY78RjuSE2bd16nNAkdfZ36I",
  delegate:
    '{"crv":"Ed25519","kty":"OKP","x":"PuKopyg8sv1yiUPaoSfvCeSDBxqLS8aZukUi8JsUz94"}',
  audienceScopes: [
    { audience: "https://api.example", scopes: ["resource:read"] }
  ],
  id: "0x4444444444444444444444444444444444444444444444444444444444444444",
  epoch: 7,
  validAfter: 1699999000,
  validUntil: 1700003600,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 1,
  delegateProfile: "ed25519",
  requireNonReplayable: true,
  requiredComponents: ["@authority"],
  parentGrantHash:
    "0xc09d7f9eccfeeb77e98b5aaf8aa11e9e2ed06e1a9ab5c5e9f3e5779193baaee7"
}
/** Issued by the P-256 key in `p0` to an Ed25519 key, which issues `q2`. */
export const q1: DelegationLink = {
  grant: q1Grant,
  signature:
    "0xdb6f273f6fd54e16f4ac0a7a0c316dc727c7403d6feaff6b2d67f44788b4081543aa41e76142a8bcbb733a30a6a7bb4fb7bf8d541ea9d540d6b2f48fcd3c6000"
}
export const q2Grant: Delegation = {
  issuer:
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:ts1eTI_oZYXecqXBULbizrUm9_vtL32WjRh2-lHeOZ8",
  delegate:
    '{"crv":"P-256","kty":"EC","x":"Ytl3nb7psFNAQnQtOrVMrcHSOJgPzpfbtN2dwdtvs5M","y":"rVrMvZHp2CRP8V13EWfO4KLtUfa752p42lQKag8JlX4"}',
  audienceScopes: [
    { audience: "https://api.example", scopes: ["resource:read"] }
  ],
  id: "0x5555555555555555555555555555555555555555555555555555555555555555",
  epoch: 7,
  validAfter: 1699999000,
  validUntil: 1700003600,
  maxRequestValiditySeconds: 60,
  remainingDelegations: 0,
  delegateProfile: "ecdsa-p256-sha256",
  requireNonReplayable: true,
  requiredComponents: ["@authority"],
  parentGrantHash:
    "0x86914d13882258958311e14ce6b87dbdfde260f6dc5abf9cd23095b6adfeecda"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0xc62e50ee64f7145fc2a394fffaf530391584dff9a2ba6389d52daeea9c92c1ec3bd41ab91c0ddbd4fe92a31d8c40a0dfd8179d40eba503b3cae634798dc41e01"
}

/** The exact link Byte Sequences of test-vectors.md, base64-encoded. */
export const p0Base64 =
  "jXgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVhBvaZ3/YwE+/o+mkBmU0Qj+hK1fZApnh2JtKSN/gJLs7JcN7I522Pxy+fWXo2WYPAa7PiIYwlhxACUYaPzT0lRchw="
export const q1Base64 =
  "jHhPeyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IlB1S29weWc4c3YxeWlVUGFvU2Z2Q2VTREJ4cUxTOGFadWtVaThKc1V6OTQifYGCc2h0dHBzOi8vYXBpLmV4YW1wbGWBbXJlc291cmNlOnJlYWRYIEREREREREREREREREREREREREREREREREREREREREREGmVT7RgaZVP/EBg8AWdlZDI1NTE59YFqQGF1dGhvcml0eVggwJ1/nsz+63fpi1qviqEeni7QbhqatcXp8+V3kZO6rudYQNtvJz9v1U4W9KwKegwxbccnx0A9b+r/ay1n9EeItAgVQ6pB52FCqLy7czowpqe7T7e/jVQeqdVA1rL0j808YAA="
export const q2Base64 =
  "jHh+eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ill0bDNuYjdwc0ZOQVFuUXRPclZNcmNIU09KZ1B6cGZidE4yZHdkdHZzNU0iLCJ5IjoiclZyTXZaSHAyQ1JQOFYxM0VXZk80S0x0VWZhNzUycDQybFFLYWc4SmxYNCJ9gYJzaHR0cHM6Ly9hcGkuZXhhbXBsZYFtcmVzb3VyY2U6cmVhZFggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUaZVPtGBplU/8QGDwAcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVgghpFNE4giWJWDEeFM5rh9vf3iYPbcWr+c0jCVtq3+7NpYQMYuUO5k9xRfwqOU//r1MDkVhN/5orpjidUtruqcksHsO9QauRwN29T+kqMdjECg39gXnUDrpQOzyuY0eY3EHgE="

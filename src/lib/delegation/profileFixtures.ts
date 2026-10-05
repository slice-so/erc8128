import type { Delegation, DelegationLink } from "../../types"

// Public fixture keys from ERC-8395; signatures use the verifier-bound draft domain.
export const p0Grant: Delegation = {
  issuer: "eip155:1:0x2b5ad5c4795c026514f8317c7a215e218dccd6cf",
  delegate:
    '{"crv":"P-256","kty":"EC","x":"sBoXKnakYCyS0yQsuJfd4wJMdA3rshW0xrCq6Twikak","y":"6FwQdDI32tVv7A4t-6cDeRwA93Acfha9_XxIU4_Hf-I"}',
  audiencePermissions: [
    { audience: "https://api.example", permissions: ["resource:read"] }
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
    "0x74e85bf20b8c74d26f9514b9e0dfdf64cb41d279e062eac8e2dcb972886d97dc55bc6cba3406026299eb7a487b34d92798e4cca7c91aedf8e277adcffbdbf1821b"
}
export const q1Grant: Delegation = {
  issuer:
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:uhdbksqePVMcTx2Fvr5RY78RjuSE2bd16nNAkdfZ36I",
  delegate:
    '{"crv":"Ed25519","kty":"OKP","x":"PuKopyg8sv1yiUPaoSfvCeSDBxqLS8aZukUi8JsUz94"}',
  audiencePermissions: [
    { audience: "https://api.example", permissions: ["resource:read"] }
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
    "0x3af591a698a22aef5cb2386b9fc0ab8c7c26268a69bda5ad0b2458d24b8d8237"
}
/** Issued by the P-256 key in `p0` to an Ed25519 key, which issues `q2`. */
export const q1: DelegationLink = {
  grant: q1Grant,
  signature:
    "0x44dcd5262f2cf9b40a5f9379983b6ff006d46723e34d4440a654aaed08fe4ba83343ea4db94e6bb66bb5681ec0553815a3437e756f19e58ce0dbc95cff6698d0"
}
export const q2Grant: Delegation = {
  issuer:
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:ts1eTI_oZYXecqXBULbizrUm9_vtL32WjRh2-lHeOZ8",
  delegate:
    '{"crv":"P-256","kty":"EC","x":"Ytl3nb7psFNAQnQtOrVMrcHSOJgPzpfbtN2dwdtvs5M","y":"rVrMvZHp2CRP8V13EWfO4KLtUfa752p42lQKag8JlX4"}',
  audiencePermissions: [
    { audience: "https://api.example", permissions: ["resource:read"] }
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
    "0x24fde4ec5076c40f52edda0b1539e667324f32028059228338dcfd7ec6de7056"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0xf6b53b07a05089cd853b94f25d40e6ca5dec464402c5d4531d94017aa89a3a802f538a869a9623fd9f21f5d0726ef1737a786537462659e9ddcb41491fe04905"
}

/** The exact link Byte Sequences of test-vectors.md, base64-encoded. */
export const p0Base64 =
  "jXgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVhBdOhb8guMdNJvlRS54N/fZMtB0nngYurI4ty5cohtl9xVvGy6NAYCYpnrekh7NNknmOTMp8ka7fjid63P+9vxghs="
export const q1Base64 =
  "jHhPeyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IlB1S29weWc4c3YxeWlVUGFvU2Z2Q2VTREJ4cUxTOGFadWtVaThKc1V6OTQifYGCc2h0dHBzOi8vYXBpLmV4YW1wbGWBbXJlc291cmNlOnJlYWRYIEREREREREREREREREREREREREREREREREREREREREREGmVT7RgaZVP/EBg8AWdlZDI1NTE59YFqQGF1dGhvcml0eVggOvWRppiiKu9csjhrn8CrjHwmJoppvaWtCyRY0kuNgjdYQETc1SYvLPm0Cl+TeZg7b/AG1Gcj401EQKZUqu0I/kuoM0PqTblOa7ZrtWgewFU4FaNDfnVvGeWM4NvJXP9mmNA="
export const q2Base64 =
  "jHh+eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ill0bDNuYjdwc0ZOQVFuUXRPclZNcmNIU09KZ1B6cGZidE4yZHdkdHZzNU0iLCJ5IjoiclZyTXZaSHAyQ1JQOFYxM0VXZk80S0x0VWZhNzUycDQybFFLYWc4SmxYNCJ9gYJzaHR0cHM6Ly9hcGkuZXhhbXBsZYFtcmVzb3VyY2U6cmVhZFggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUaZVPtGBplU/8QGDwAcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVggJP3k7FB2xA9S7doLFTnmZzJPMgKAWSKDONz9fsbecFZYQPa1OwegUInNhTuU8l1A5spd7EZEAsXUUx2UAXqomjqAL1OKhpqWI/2fIfXQcm7xc3p4ZTdGJlnp3ctBSR/gSQU="

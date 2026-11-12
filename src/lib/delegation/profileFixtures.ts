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
  requiredComponents: ["@authority"],
  parentGrantHash:
    "0x0000000000000000000000000000000000000000000000000000000000000000"
}
export const p0: DelegationLink = {
  grant: p0Grant,
  signature:
    "0xb3b8a850aa12693204519cf0f5392a8723743e525d8d194c03c677e7fc7a5b345f51631df1c61704a6e7aa6a0f49bc47237bc1fde3bb597f8d30f49390c68f9d1c"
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
  requiredComponents: ["@authority"],
  parentGrantHash:
    "0xfd3e5af8cb32feee064272b1b69423b5f82dea019996e588f6902edb7fdd6051"
}
/** Issued by the P-256 key in `p0` to an Ed25519 key, which issues `q2`. */
export const q1: DelegationLink = {
  grant: q1Grant,
  signature:
    "0xbb43b83f3ff3d65935839f71ebd39de10508c1688074c55b8dd25c06a47ce547a939bd2c348d21ce77fa3bb0c68ed1e24b32f76f2da0d0302dcccfd26bceda17"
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
  requiredComponents: ["@authority"],
  parentGrantHash:
    "0xdaa0edebace700d536fe21173ec6e71292b0f12edb3d911c94fb89fa9704559b"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0x5418cdb72c186480c8c658a024c13300bc482467d662458ecec59d3605beb2e99c0e95a88dbda48522b11289bad2fe77d1499c8f61125aa1f8e28ee682d15a01"
}

/** The exact link Byte Sequences of test-vectors.md, base64-encoded. */
export const p0Base64 =
  "jHgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU2gWpAYXV0aG9yaXR5WEGzuKhQqhJpMgRRnPD1OSqHI3Q+Ul2NGUwDxnfn/HpbNF9RYx3xxhcEpueqag9JvEcje8H947tZf40w9JOQxo+dHA=="
export const q1Base64 =
  "i3hPeyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IlB1S29weWc4c3YxeWlVUGFvU2Z2Q2VTREJ4cUxTOGFadWtVaThKc1V6OTQifYGCc2h0dHBzOi8vYXBpLmV4YW1wbGWBbXJlc291cmNlOnJlYWRYIEREREREREREREREREREREREREREREREREREREREREREGmVT7RgaZVP/EBg8AWdlZDI1NTE5gWpAYXV0aG9yaXR5WCD9Plr4yzL+7gZCcrG2lCO1+C3qAZmW5Yj2kC7bf91gUVhAu0O4Pz/z1lk1g59x69Od4QUIwWiAdMVbjdJcBqR85UepOb0sNI0hznf6O7DGjtHiSzL3by2g0DAtzM/Sa87aFw=="
export const q2Base64 =
  "i3h+eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ill0bDNuYjdwc0ZOQVFuUXRPclZNcmNIU09KZ1B6cGZidE4yZHdkdHZzNU0iLCJ5IjoiclZyTXZaSHAyQ1JQOFYxM0VXZk80S0x0VWZhNzUycDQybFFLYWc4SmxYNCJ9gYJzaHR0cHM6Ly9hcGkuZXhhbXBsZYFtcmVzb3VyY2U6cmVhZFggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUaZVPtGBplU/8QGDwAcWVjZHNhLXAyNTYtc2hhMjU2gWpAYXV0aG9yaXR5WCDaoO3rrOcA1Tb+IRc+xucSkrDxLts9kRyU+4n6lwRVm1hAVBjNtywYZIDIxligJMEzALxIJGfWYkWOzsWdNgW+sumcDpWojb2khSKxEom60v530Umcj2ESWqH44o7mgtFaAQ=="

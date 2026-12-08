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
    "0xc16401336e5d01df839c789a369e5e1958f851a352795f4fd59ed7ef8ad63ade49728343ded128b2430985fa22e888aaee0e7098f711853cbc9f63a901f8c4a11c"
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
    "0x9076f9d9e2fa7fb6129100dc1d14718da13940627aa8eca15c02c1dca3693a37"
}
/** Issued by the P-256 key in `p0` to an Ed25519 key, which issues `q2`. */
export const q1: DelegationLink = {
  grant: q1Grant,
  signature:
    "0xce02f19dac426b63cf4e1d8d7bc0f78e58e4117c211b2d882af3d4765fc310e0af7f5fe51d1f31afd1107f8b6c281461a5c3f92be60c3e5388a8a6c87ffa26aa"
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
    "0x0e9b33ebb4e37986b080424da47f55718839f411978283645b486d221e3f1779"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0x89825a7f77bcdc1753655ab38b697107f4f2f5787760d3d9358b10ecb67a091acfb5d5c0215bb519db7ae6026b4427ec39fb8d959765c4d9864aa2ce07fa6c09"
}

/** The exact link Byte Sequences of test-vectors.md, base64-encoded. */
export const p0Base64 =
  "jHgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU2gWpAYXV0aG9yaXR5WEHBZAEzbl0B34OceJo2nl4ZWPhRo1J5X0/VntfvitY63klyg0Pe0SiyQwmF+iLoiKruDnCY9xGFPLyfY6kB+MShHA=="
export const q1Base64 =
  "i3hPeyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IlB1S29weWc4c3YxeWlVUGFvU2Z2Q2VTREJ4cUxTOGFadWtVaThKc1V6OTQifYGCc2h0dHBzOi8vYXBpLmV4YW1wbGWBbXJlc291cmNlOnJlYWRYIEREREREREREREREREREREREREREREREREREREREREREGmVT7RgaZVP/EBg8AWdlZDI1NTE5gWpAYXV0aG9yaXR5WCCQdvnZ4vp/thKRANwdFHGNoTlAYnqo7KFcAsHco2k6N1hAzgLxnaxCa2PPTh2Ne8D3jljkEXwhGy2IKvPUdl/DEOCvf1/lHR8xr9EQf4tsKBRhpcP5K+YMPlOIqKbIf/omqg=="
export const q2Base64 =
  "i3h+eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ill0bDNuYjdwc0ZOQVFuUXRPclZNcmNIU09KZ1B6cGZidE4yZHdkdHZzNU0iLCJ5IjoiclZyTXZaSHAyQ1JQOFYxM0VXZk80S0x0VWZhNzUycDQybFFLYWc4SmxYNCJ9gYJzaHR0cHM6Ly9hcGkuZXhhbXBsZYFtcmVzb3VyY2U6cmVhZFggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUaZVPtGBplU/8QGDwAcWVjZHNhLXAyNTYtc2hhMjU2gWpAYXV0aG9yaXR5WCAOmzPrtON5hrCAQk2kf1VxiDn0EZeCg2RbSG0iHj8XeVhAiYJaf3e83BdTZVqzi2lxB/Ty9Xh3YNPZNYsQ7LZ6CRrPtdXAIVu1Gdt65gJrRCfsOfuNlZdlxNmGSqLOB/psCQ=="

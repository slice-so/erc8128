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
    "0xf5e0dd945c203633f31aae803cc4e36d02c207a9a8d85b6f45d523e4a4fd7d3a443d4547f13ee669b8942a0691500dd5f47f388ad18f2518417c0802a99d746f1b"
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
    "0x6efcb573079de13397aaf245590635a800c19f18b496e9a1e73bdab52464c45a"
}
/** Issued by the P-256 key in `p0` to an Ed25519 key, which issues `q2`. */
export const q1: DelegationLink = {
  grant: q1Grant,
  signature:
    "0x1c918f615e55db07cb13b281b85b53f961439faf16fc68b70fef9f4b32ea21e327ee795aa35dcb4eebc5a42622e8ae35c69865d266a9343e6d13270e88b26311"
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
    "0xdebafd58bd7dd17df92616f8f7d4ae609b6a3601d8ab543803bd66ee1b8baa35"
}
export const q2: DelegationLink = {
  grant: q2Grant,
  signature:
    "0x9191cbe3d161548a7f8779c240f1903f70c377aad6025606857380a03ab489977708d98b2c3cbf9542b46d76ffe95825c1227776bf1e658155dbac3f4ca95908"
}

/** The exact link Byte Sequences of test-vectors.md, base64-encoded. */
export const p0Base64 =
  "jXgzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCAzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVhB9eDdlFwgNjPzGq6APMTjbQLCB6mo2FtvRdUj5KT9fTpEPUVH8T7mabiUKgaRUA3V9H84itGPJRhBfAgCqZ10bxs="
export const q1Base64 =
  "jHhPeyJjcnYiOiJFZDI1NTE5Iiwia3R5IjoiT0tQIiwieCI6IlB1S29weWc4c3YxeWlVUGFvU2Z2Q2VTREJ4cUxTOGFadWtVaThKc1V6OTQifYGCc2h0dHBzOi8vYXBpLmV4YW1wbGWBbXJlc291cmNlOnJlYWRYIEREREREREREREREREREREREREREREREREREREREREREGmVT7RgaZVP/EBg8AWdlZDI1NTE59YFqQGF1dGhvcml0eVggbvy1cwed4TOXqvJFWQY1qADBnxi0lumh5zvatSRkxFpYQByRj2FeVdsHyxOygbhbU/lhQ5+vFvxotw/vn0sy6iHjJ+55WqNdy07rxaQmIuiuNcaYZdJmqTQ+bRMnDoiyYxE="
export const q2Base64 =
  "jHh+eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ill0bDNuYjdwc0ZOQVFuUXRPclZNcmNIU09KZ1B6cGZidE4yZHdkdHZzNU0iLCJ5IjoiclZyTXZaSHAyQ1JQOFYxM0VXZk80S0x0VWZhNzUycDQybFFLYWc4SmxYNCJ9gYJzaHR0cHM6Ly9hcGkuZXhhbXBsZYFtcmVzb3VyY2U6cmVhZFggVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUaZVPtGBplU/8QGDwAcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVgg3rr9WL190X35Jhb499SuYJtqNgHYq1Q4A71m7huLqjVYQJGRy+PRYVSKf4d5wkDxkD9ww3eq1gJWBoVzgKA6tImXdwjZiyw8v5VCtG12/+lYJcEid3a/HmWBVdusP0ypWQg="

/**
 * Root signs `s0` for signing chain 8453, as an EOA on Base does, while its
 * Revocation Account stays `eip155:1`. Its P-256 delegate issues `s1`, which
 * carries no signing chain ID: its domain is the inherited chain 1.
 */
export const s0Grant: Delegation = {
  ...p0Grant,
  id: "0x6666666666666666666666666666666666666666666666666666666666666666"
}
export const s0: DelegationLink = {
  grant: s0Grant,
  signingChainId: 8453,
  signature:
    "0xba2add2a8619dfdf9a9879dab803692ad040e05b9068a83b57bf4f54b11b7bee08ca7e89783a2021e83861bc934ae65ccb8a504e611ff35b48a6953eb42d3a251b"
}
export const s1Grant: Delegation = {
  ...q2Grant,
  issuer:
    "urn:ietf:params:oauth:jwk-thumbprint:sha-256:uhdbksqePVMcTx2Fvr5RY78RjuSE2bd16nNAkdfZ36I",
  id: "0x7777777777777777777777777777777777777777777777777777777777777777",
  parentGrantHash:
    "0x6a2cf5df856be80c8e276d899aece180d18dc3e1a0f57206d01f55e0dee78bf4"
}
export const s1: DelegationLink = {
  grant: s1Grant,
  signature:
    "0x1c9306143ea7a169d323c243268f1c61edd6938aec37ca87ccba72106ef11198331e4b98af06f2bb5781cbc3da1506f96d8895ba3b7772cb738ed2bfd4fcd787"
}
export const s0Base64 =
  "jngzZWlwMTU1OjE6MHgyYjVhZDVjNDc5NWMwMjY1MTRmODMxN2M3YTIxNWUyMThkY2NkNmNmeH57ImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ4Ijoic0JvWEtuYWtZQ3lTMHlRc3VKZmQ0d0pNZEEzcnNoVzB4ckNxNlR3aWthayIsInkiOiI2RndRZERJMzJ0VnY3QTR0LTZjRGVSd0E5M0FjZmhhOV9YeElVNF9IZi1JIn2BgnNodHRwczovL2FwaS5leGFtcGxlgW1yZXNvdXJjZTpyZWFkWCBmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZgcaZVPtGBplU/8QGDwCcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eRkhBVhBuirdKoYZ39+amHnauANpKtBA4FuQaKg7V79PVLEbe+4Iyn6JeDogIeg4YbyTSuZcy4pQTmEf81tIppU+tC06JRs="
export const s1Base64 =
  "jHh+eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ill0bDNuYjdwc0ZOQVFuUXRPclZNcmNIU09KZ1B6cGZidE4yZHdkdHZzNU0iLCJ5IjoiclZyTXZaSHAyQ1JQOFYxM0VXZk80S0x0VWZhNzUycDQybFFLYWc4SmxYNCJ9gYJzaHR0cHM6Ly9hcGkuZXhhbXBsZYFtcmVzb3VyY2U6cmVhZFggd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3caZVPtGBplU/8QGDwAcWVjZHNhLXAyNTYtc2hhMjU29YFqQGF1dGhvcml0eVggaiz134Vr6AyOJ22JmuzhgNGNw+Gg9XIG0B9V4N7ni/RYQByTBhQ+p6Fp0yPCQyaPHGHt1pOK7DfKh8y6chBu8RGYMx5LmK8G8rtXgcvD2hUG+W2Ilbo7d3LLc47Sv9T814c="

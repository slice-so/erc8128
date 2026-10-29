import { describe, expect, test } from "bun:test"
import { signRequest } from "../sign"
import { isNonceRequiredRefusal } from "./nonceRetry"

const signer = {
  address: "0x1111111111111111111111111111111111111111" as const,
  chainId: 1,
  signMessage: async () => `0x${"11".repeat(65)}` as `0x${string}`
}
const offer = (tag: string, nonce = ";nonce") =>
  `sig=("@scheme" "@authority" "@method" "@path" "@query");keyid;created;expires;tag="${tag}"${nonce}`
const delegatedOffer = (nonce = ";nonce") =>
  `sig=("@scheme" "@authority" "@method" "@path" "@query" "erc-8128-delegation";sf);keyid;created;expires;tag="erc8128-delegated"${nonce}`
const refusal = (headers: Record<string, string>, status = 401) =>
  new Response(null, { status, headers })
const nonceLess = () =>
  signRequest("https://api.example/orders", signer, { nonce: null })
const delegatedNonceLess = () =>
  new Request("https://api.example/orders", {
    headers: {
      "signature-input":
        'request=("@authority" "erc-8128-delegation";sf);created=1700000000;expires=1700000060;keyid="eip155:1:0x1111111111111111111111111111111111111111";tag="erc8128-delegated"',
      signature: "request=:AAAA:"
    }
  })

describe("isNonceRequiredRefusal", () => {
  test("accepts each nonce reason from the ERC8128 challenge", async () => {
    const request = await nonceLess()
    for (const reason of [
      "nonce_required",
      "replayable_not_allowed",
      "delegation_nonce_required"
    ]) {
      expect(
        isNonceRequiredRefusal(
          refusal({ "www-authenticate": `ERC8128 error="${reason}"` }),
          request
        )
      ).toBe(true)
    }
  })

  test("lets the challenge's other reasons win over Accept-Signature", async () => {
    const request = await nonceLess()
    for (const reason of ["bad_signature", "request_expired"]) {
      expect(
        isNonceRequiredRefusal(
          refusal({
            "accept-signature": offer("erc8128"),
            "www-authenticate": `ERC8128 error="${reason}"`
          }),
          request
        )
      ).toBe(false)
    }
  })

  test("finds the ERC8128 challenge after a Bearer challenge", async () => {
    expect(
      isNonceRequiredRefusal(
        refusal({
          "www-authenticate":
            'Bearer realm="api", error="invalid_token", ERC8128 error="nonce_required"'
        }),
        await nonceLess()
      )
    ).toBe(true)
  })

  test("refuses other statuses and redirected responses", async () => {
    const request = await nonceLess()
    const headers = { "www-authenticate": 'ERC8128 error="nonce_required"' }
    expect(isNonceRequiredRefusal(refusal(headers, 403), request)).toBe(false)
    expect(isNonceRequiredRefusal(refusal(headers, 200), request)).toBe(false)
    const redirected = refusal(headers)
    Object.defineProperty(redirected, "redirected", { value: true })
    expect(isNonceRequiredRefusal(redirected, request)).toBe(false)
  })

  test("refuses a request without a signature or with a nonce", async () => {
    const response = refusal({
      "www-authenticate": 'ERC8128 error="nonce_required"'
    })
    expect(
      isNonceRequiredRefusal(response, new Request("https://api.example/"))
    ).toBe(false)
    expect(
      isNonceRequiredRefusal(
        response,
        await signRequest("https://api.example/orders", signer, {
          nonce: "used"
        })
      )
    ).toBe(false)
  })

  test("without a reason, every Accept-Signature member for the tag must require a nonce", async () => {
    const request = await nonceLess()
    const check = (acceptSignature: string, challenge?: string) =>
      isNonceRequiredRefusal(
        refusal({
          "accept-signature": acceptSignature,
          ...(challenge === undefined ? {} : { "www-authenticate": challenge })
        }),
        request
      )
    expect(check(offer("erc8128"))).toBe(true)
    expect(check(offer("erc8128", ';nonce="server-nonce"'))).toBe(true)
    expect(check(offer("erc8128"), 'ERC8128 scope="orders:read"')).toBe(true)
    expect(check(`${offer("erc8128")}, ${delegatedOffer("")}`)).toBe(true)
    expect(check(offer("erc8128", ""))).toBe(false)
    expect(
      check(`${offer("erc8128")}, ${offer("erc8128", "").replace("sig", "b")}`)
    ).toBe(false)
    expect(check(delegatedOffer())).toBe(false)
    expect(check("not a dictionary")).toBe(false)
    expect(check(offer("erc8128"), 'ERC8128 error="future_reason"')).toBe(false)
    expect(
      isNonceRequiredRefusal(
        refusal({ "www-authenticate": "ERC8128" }),
        request
      )
    ).toBe(false)
  })

  test("filters Accept-Signature by the delegated tag", () => {
    const request = delegatedNonceLess()
    const check = (acceptSignature: string) =>
      isNonceRequiredRefusal(
        refusal({ "accept-signature": acceptSignature }),
        request
      )
    expect(check(delegatedOffer())).toBe(true)
    expect(check(offer("erc8128"))).toBe(false)
    expect(check(`${offer("erc8128", "")}, ${delegatedOffer()}`)).toBe(true)
  })
})

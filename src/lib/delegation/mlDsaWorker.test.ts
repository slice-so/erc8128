import { afterAll, describe, expect, test } from "bun:test"
import fixture from "../../../test/fixtures/ml-dsa-44-vectors.json"
import { loadMlDsaWithoutWebCrypto } from "../../../test/mlDsaWithoutWebCrypto"
import type { MlDsaWorkerReply, MlDsaWorkerRequest } from "../../types"
import { createMlDsaDelegateSigner, verifyMlDsaSignature } from "./mlDsa"
import { getMlDsaWorkerRunner } from "./mlDsaWorker"

// A browser without WebCrypto's ML-DSA, whose seeds sign in a worker.
const browser = await loadMlDsaWithoutWebCrypto()
const bytes = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))
const vector = fixture.keyGen.vectors[0]
if (vector === undefined) throw new Error("Key vector is missing.")
const seed = bytes(vector.seed)
const publicKey = bytes(vector.pk)
const message = new TextEncoder().encode("signature base")
const workerFailure = "The ML-DSA signing worker failed."

const started: Worker[] = []
afterAll(() => {
  for (const worker of started) worker.terminate()
})
/** Starts the signing worker a page would, counting each start. */
const signingWorker = () => {
  const worker = new Worker(
    new URL("../../../test/mlDsaSigningWorker.ts", import.meta.url).href,
    { type: "module" }
  )
  started.push(worker)
  return worker
}

describe("ML-DSA signing off the main thread", () => {
  test("a seed signs in the worker where WebCrypto has no ML-DSA, as FIPS 204's key", async () => {
    let starts = 0
    const start = () => {
      starts += 1
      return signingWorker()
    }
    const signer = await browser.createMlDsaDelegateSigner(
      { seed },
      { worker: start }
    )
    const signatures = await Promise.all([
      signer.sign(message),
      signer.sign(message.subarray(1))
    ])
    // ACVP keyGen tcId 1's public key verifies what its seed signed.
    expect(
      await verifyMlDsaSignature(
        "ML-DSA-44",
        publicKey,
        signatures[0] ?? new Uint8Array(),
        message
      )
    ).toBe(true)
    expect(
      await verifyMlDsaSignature(
        "ML-DSA-44",
        publicKey,
        signatures[1] ?? new Uint8Array(),
        message.subarray(1)
      )
    ).toBe(true)
    // Another signer given the same start shares its worker.
    const kept = await browser.createMlDsaDelegateSigner(
      { delegateProfile: "ML-DSA-44", delegate: signer.delegate, key: seed },
      { worker: start }
    )
    expect(
      await verifyMlDsaSignature(
        "ML-DSA-44",
        publicKey,
        await kept.sign(message),
        message
      )
    ).toBe(true)
    expect(starts).toBe(1)
  })

  test("WebCrypto signs where the runtime has ML-DSA, a kept seed included, and the worker never starts", async () => {
    let starts = 0
    const start = () => {
      starts += 1
      return signingWorker()
    }
    for (const input of [
      { seed },
      {
        delegateProfile: "ML-DSA-44" as const,
        delegate: (await createMlDsaDelegateSigner({ seed })).delegate,
        key: seed
      }
    ]) {
      const signer = await createMlDsaDelegateSigner(input, { worker: start })
      expect(
        await verifyMlDsaSignature(
          "ML-DSA-44",
          publicKey,
          await signer.sign(message),
          message
        )
      ).toBe(true)
    }
    expect(starts).toBe(0)
  })

  test("the worker answers only signing requests", async () => {
    const worker = signingWorker()
    const replies: MlDsaWorkerReply[] = []
    const answered = new Promise<void>((resolve) => {
      worker.onmessage = ({ data }: MessageEvent<MlDsaWorkerReply>) => {
        replies.push(data)
        if (replies.length === 2) resolve()
      }
    })
    worker.postMessage("not a request")
    worker.postMessage({ id: 1, delegateProfile: "ML-DSA-44", seed, message })
    worker.postMessage({
      id: 2,
      delegateProfile: "ML-DSA-44",
      seed: seed.slice(1),
      message
    })
    worker.postMessage({
      id: 3,
      delegateProfile: "ML-DSA-44",
      seed,
      message
    } satisfies MlDsaWorkerRequest)
    await answered
    // Requests are answered as each finishes, not in order.
    expect(replies.map(({ id }) => id).sort()).toEqual([1, 3])
    for (const reply of replies) {
      if (!("signature" in reply)) throw new Error("The worker didn't sign.")
      expect(
        await verifyMlDsaSignature(
          "ML-DSA-44",
          publicKey,
          reply.signature,
          message
        )
      ).toBe(true)
    }
  })
})

describe("the ML-DSA worker's runner", () => {
  /**
   * Fake workers answering as `respond` says, or failing as a worker does;
   * `opened` counts the workers started.
   */
  const workers = (
    respond: () => "sign" | "failed" | "error" | "messageerror" | "throw"
  ) => {
    let opened = 0
    const start = () => {
      opened += 1
      if (respond() === "throw") throw new Error("Blocked by policy.")
      const worker = {
        onerror: null as (() => void) | null,
        onmessage: null as ((event: { data: MlDsaWorkerReply }) => void) | null,
        onmessageerror: null as (() => void) | null,
        postMessage: ({ id }: MlDsaWorkerRequest) =>
          queueMicrotask(() => {
            const reply = respond()
            if (reply === "error") worker.onerror?.()
            else if (reply === "messageerror") worker.onmessageerror?.()
            else
              worker.onmessage?.({
                data:
                  reply === "sign"
                    ? { id, signature: new Uint8Array([id]) }
                    : { id, failed: true }
              })
          }),
        terminate: () => {}
      }
      return worker as never
    }
    return { opened: () => opened, run: getMlDsaWorkerRunner(start) }
  }
  const request = { delegateProfile: "ML-DSA-44" as const, seed, message }

  test("answers each request with its own signature, from one worker", async () => {
    const { opened, run } = workers(() => "sign")
    expect(await Promise.all([run(request), run(request)])).toEqual([
      new Uint8Array([1]),
      new Uint8Array([2])
    ])
    expect(opened()).toBe(1)
  })

  test("refuses a request the worker couldn't sign, and keeps the worker", async () => {
    const { opened, run } = workers(() => "failed")
    await expect(run(request)).rejects.toThrow(workerFailure)
    await expect(run(request)).rejects.toThrow(workerFailure)
    expect(opened()).toBe(1)
  })

  test("starts another worker after one fails or can't start", async () => {
    for (const failure of ["error", "messageerror", "throw"] as const) {
      let failing = true
      const { opened, run } = workers(() => (failing ? failure : "sign"))
      await expect(run(request)).rejects.toThrow(workerFailure)
      failing = false
      expect(await run(request)).toEqual(new Uint8Array([2]))
      expect(opened()).toBe(2)
    }
  })
})

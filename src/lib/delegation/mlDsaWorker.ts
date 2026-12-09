import type {
  MlDsaSignerOptions,
  MlDsaWorkerReply,
  MlDsaWorkerRequest
} from "../../types"
import { Erc8128Error } from "../Erc8128Error"

type StartWorker = NonNullable<MlDsaSignerOptions["worker"]>
type RunInWorker = (
  request: Omit<MlDsaWorkerRequest, "id">
) => Promise<Uint8Array>

/** One worker for each start function, so signers sharing one share it. */
const runners = new WeakMap<StartWorker, RunInWorker>()

/**
 * Sends signing requests to the worker `start` opens, on the first request
 * and again after it fails. A worker that fails, or can't start, rejects
 * every request it holds; one that can't sign rejects that request alone.
 */
export function getMlDsaWorkerRunner(start: StartWorker): RunInWorker {
  let run = runners.get(start)
  if (run === undefined) {
    run = createRunner(start)
    runners.set(start, run)
  }
  return run
}

function createRunner(start: StartWorker): RunInWorker {
  let worker: Worker | undefined
  let lastId = 0
  const pending = new Map<
    number,
    {
      resolve: (signature: Uint8Array) => void
      reject: (error: Erc8128Error) => void
    }
  >()
  const failAll = () => {
    worker?.terminate()
    worker = undefined
    for (const { reject } of pending.values()) reject(workerFailed())
    pending.clear()
  }
  const open = () => {
    const started = start()
    started.onmessage = ({ data }: MessageEvent<MlDsaWorkerReply>) => {
      const request = pending.get(data.id)
      pending.delete(data.id)
      if ("signature" in data) request?.resolve(data.signature)
      else request?.reject(workerFailed())
    }
    started.onerror = failAll
    started.onmessageerror = failAll
    return started
  }
  return (request) =>
    new Promise((resolve, reject) => {
      lastId += 1
      const id = lastId
      pending.set(id, { resolve, reject })
      try {
        worker ??= open()
        worker.postMessage({ ...request, id } satisfies MlDsaWorkerRequest)
      } catch {
        failAll()
      }
    })
}

function workerFailed(): Erc8128Error {
  return new Erc8128Error(
    "CRYPTO_UNAVAILABLE",
    "The ML-DSA signing worker failed."
  )
}

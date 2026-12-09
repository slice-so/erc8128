import { spyOn } from "bun:test"

type MlDsaModule = typeof import("../src/lib/delegation/mlDsa")

/**
 * A copy of the ML-DSA module that finds no ML-DSA in WebCrypto, as a browser
 * without it: its one probe of each parameter set fails, and it keeps that
 * answer. The runtime's own copy still uses WebCrypto.
 */
export async function loadMlDsaWithoutWebCrypto(): Promise<MlDsaModule> {
  const specifier = "../src/lib/delegation/mlDsa.ts?without-webcrypto"
  const module: MlDsaModule = await import(specifier)
  const importKey = spyOn(crypto.subtle, "importKey").mockImplementation(() =>
    Promise.reject(new Error("This runtime has no ML-DSA."))
  )
  try {
    for (const profile of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      const probe = new Uint8Array(1)
      if ((await module.importMlDsaKey(profile, probe)) !== probe) {
        throw new Error("The copy found ML-DSA in WebCrypto.")
      }
    }
  } finally {
    importKey.mockRestore()
  }
  return module
}

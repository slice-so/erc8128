import type { SelectedSignature, VerifyResult } from "../../types"
import { Erc8128Error } from "../Erc8128Error"
import {
  parseSignatureDictionary,
  parseSignatureInputDictionary
} from "./createSignatureInput"

/** Parse both complete RFC 9651 Dictionaries before candidate evaluation. */
export function selectSignatureFromHeaders(args: {
  signatureInputHeader: string
  signatureHeader: string
}):
  | { ok: true; selected: SelectedSignature[] }
  | { ok: false; result: VerifyResult } {
  try {
    const inputs = parseSignatureInputDictionary(args.signatureInputHeader)
    const signatures = parseSignatureDictionary(args.signatureHeader)
    return {
      ok: true,
      selected: inputs.map((candidate) => ({
        label: candidate.label,
        components: candidate.components,
        params: candidate.params,
        signatureParamsValue: candidate.signatureParamsValue,
        ...(signatures.get(candidate.label) === undefined
          ? {}
          : { sigB64: signatures.get(candidate.label) })
      }))
    }
  } catch (error) {
    return {
      ok: false,
      result: {
        ok: false,
        reason:
          error instanceof Erc8128Error && error.code === "LIMIT_EXCEEDED"
            ? "signature_too_large"
            : "signature_input_invalid",
        ...(error instanceof Error ? { detail: error.message } : {})
      }
    }
  }
}

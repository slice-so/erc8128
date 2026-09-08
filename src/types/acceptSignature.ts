import type { ComponentIdentifier, CoveredComponent } from "./core"
import type { BindingMode, ReplayMode } from "./signing"

export type AcceptSignatureRequestShape =
  | Request
  | {
      hasQuery: boolean
      hasBody: boolean
    }

export type AcceptSignatureSignOptions = {
  binding: BindingMode
  replay: ReplayMode
  components: CoveredComponent[]
  exactComponents?: true
  label?: string
  nonce?: string
}

export type ParsedAcceptSignatureMember = {
  label: string
  components: ComponentIdentifier[]
  requiredParams: string[]
  acceptSignatureValue: string
  nonce?: string
  /** Registered algorithm advertised for a delegated signature; absent means Ethereum. */
  alg?: string
  signOptions?: AcceptSignatureSignOptions
  tag: "erc8128" | "erc8128-delegated"
}

export type SelectAcceptSignatureRetryOptionsArgs = {
  members: Pick<
    ParsedAcceptSignatureMember,
    "alg" | "components" | "label" | "nonce" | "requiredParams" | "tag"
  >[]
  requestShape: AcceptSignatureRequestShape
  attemptedOptions?: Array<Partial<AcceptSignatureSignOptions> | undefined>
  /** Client posture that a server-provided retry must not weaken. */
  minimumOptions?: Partial<AcceptSignatureSignOptions>
  tag?: "erc8128" | "erc8128-delegated"
  /** Existing grant-bound profile. Hints cannot select another key or profile. */
  delegateProfile?: string
}

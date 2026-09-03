import type { AccountIdentity } from "./delegation"

export type Eip155SignatureKey = AccountIdentity & {
  id: string
  label: string
  scheme: "eip155"
}

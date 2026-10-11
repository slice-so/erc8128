/**
 * The tokens a grant's `audienceScopes` confer at `audience`, a canonical origin
 * such as `new URL(url).origin`; null when `audience` is not one of its
 * Audiences. An empty list means the Audience holds no application scopes.
 */
export function getAudienceScopes(
  audienceScopes: readonly {
    readonly audience: string
    readonly scopes: readonly string[]
  }[],
  audience: string
): string[] | null {
  const entry = audienceScopes.find(
    (candidate) => candidate.audience === audience
  )
  return entry === undefined ? null : [...entry.scopes]
}

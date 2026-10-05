/**
 * The tokens a grant's `audiencePermissions` confer at `audience`, a canonical origin
 * such as `new URL(url).origin`; null when `audience` is not one of its
 * Audiences. An empty list means the Audience holds no application permissions.
 */
export function getAudiencePermissions(
  audiencePermissions: readonly {
    readonly audience: string
    readonly permissions: readonly string[]
  }[],
  audience: string
): string[] | null {
  const entry = audiencePermissions.find(
    (candidate) => candidate.audience === audience
  )
  return entry === undefined ? null : [...entry.permissions]
}

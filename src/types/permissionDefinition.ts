export type ContentAddressedPermission = {
  algorithm: "s256"
  digest: string
  value: string
}

export type PermissionDisplay = {
  summary: string
  implications?: string[]
  dataAccessed?: string[]
  irreversibleEffects?: string[]
}

export type PermissionDefinitionMetadata = {
  description: string
  definition_uri?: string
  display?: PermissionDisplay
}

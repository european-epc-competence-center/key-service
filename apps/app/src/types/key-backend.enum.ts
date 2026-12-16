/**
 * Key custody backends. Software keeps private material encrypted in PostgreSQL.
 * Azure Managed HSM keeps private material in the HSM (device custody).
 */
export enum KeyBackendId {
  SOFTWARE = "software",
  AZURE_MANAGED_HSM = "azure-managed-hsm",
}

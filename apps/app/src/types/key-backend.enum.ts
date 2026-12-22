/**
 * Key custody backends. Software keeps private material encrypted in PostgreSQL.
 * Azure Managed HSM and Google Cloud HSM keep private material in the HSM.
 */
export enum KeyBackendId {
  SOFTWARE = "software",
  AZURE_MANAGED_HSM = "azure-managed-hsm",
  GOOGLE_CLOUD_HSM = "google-cloud-hsm",
}

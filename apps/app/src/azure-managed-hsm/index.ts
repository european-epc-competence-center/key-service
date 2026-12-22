export { AzureManagedHsmModule } from "./azure-managed-hsm.module";
export { AzureManagedHsmService } from "./azure-managed-hsm.service";
export { AzureManagedHsmBackend } from "./azure-managed-hsm.backend";
export {
  azureKeyToPublicJwk,
  bytesToBase64Url,
  inferSignAlgorithm,
  serializeKeyAttestation,
} from "./azure-managed-hsm.mapper";
export { loadAzureManagedHsmConfig } from "./azure-managed-hsm.config";
export {
  AZURE_KEY_NAME_PREFIX_PATTERN,
  AZURE_MANAGED_HSM_CONFIG,
  AZURE_MANAGED_HSM_CREDENTIAL,
  AZURE_MANAGED_HSM_CRYPTO_FACTORY,
  AZURE_MANAGED_HSM_HOST_SUFFIX,
  AZURE_MANAGED_HSM_KEY_CLIENT,
} from "./azure-managed-hsm.constants";
export type { AzureManagedHsmCryptoFactory } from "./azure-managed-hsm.constants";
export type {
  AzureManagedHsmAttestationEvidence,
  AzureManagedHsmConfig,
  AzureManagedHsmCreatedKey,
  AzureManagedHsmModuleOptions,
  AzureManagedHsmPublicJwk,
  AzureManagedHsmSignAlgorithm,
} from "./azure-managed-hsm.types";

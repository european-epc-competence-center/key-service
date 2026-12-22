import { ConfigurationException } from "../types/custom-exceptions";

export function throwAzureUnavailable(): never {
  throw new ConfigurationException(
    "Azure Managed HSM is not enabled. Set AZURE_MANAGED_HSM_ENABLED=true " +
      "and AZURE_MANAGED_HSM_URL to retrieve key attestation."
  );
}

export function throwGoogleUnavailable(): never {
  throw new ConfigurationException(
    "Google Cloud HSM is not enabled. Set GOOGLE_CLOUD_HSM_ENABLED=true " +
      "and GOOGLE_CLOUD_HSM_PROJECT_ID / LOCATION / KEY_RING."
  );
}

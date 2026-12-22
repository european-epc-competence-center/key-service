import { ConfigurationException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import { loadAzureManagedHsmConfig } from "../azure-managed-hsm/azure-managed-hsm.config";
import { loadGoogleCloudHsmConfig } from "../google-cloud-hsm/google-cloud-hsm.config";

export interface KeyCustodyConfig {
  backend: KeyBackendId;
  softwareKeyAttestationEnabled: boolean;
  /** Software `/export` is allowed only when software attestation is off. */
  keyExportEnabled: boolean;
}

/**
 * Default custody backend for `POST /generate`.
 * Existing rows keep the backend stored on the row.
 */
export function loadKeyBackend(
  env: NodeJS.ProcessEnv = process.env
): KeyBackendId {
  const raw = (env.KEY_BACKEND ?? KeyBackendId.SOFTWARE).trim().toLowerCase();
  if (raw === "" || raw === KeyBackendId.SOFTWARE) {
    return KeyBackendId.SOFTWARE;
  }
  if (raw === KeyBackendId.AZURE_MANAGED_HSM) {
    return KeyBackendId.AZURE_MANAGED_HSM;
  }
  if (raw === KeyBackendId.GOOGLE_CLOUD_HSM) {
    return KeyBackendId.GOOGLE_CLOUD_HSM;
  }
  throw new ConfigurationException(
    `Invalid KEY_BACKEND "${env.KEY_BACKEND}". Use software, azure-managed-hsm, or google-cloud-hsm.`
  );
}

export function loadSoftwareKeyAttestationEnabled(
  env: NodeJS.ProcessEnv = process.env
): boolean {
  return parseEnabledFlag(
    env.SOFTWARE_KEY_ATTESTATION_ENABLED,
    "SOFTWARE_KEY_ATTESTATION_ENABLED"
  );
}

/**
 * Exactly one custody backend may be active. Software attestation is a
 * software-only feature; when it is on, private-key export is refused.
 */
export function loadKeyCustodyConfig(
  env: NodeJS.ProcessEnv = process.env
): KeyCustodyConfig {
  const backend = loadKeyBackend(env);
  const azure = loadAzureManagedHsmConfig({}, env);
  const google = loadGoogleCloudHsmConfig({}, env);
  const softwareKeyAttestationEnabled = loadSoftwareKeyAttestationEnabled(env);

  if (azure.enabled && google.enabled) {
    throw new ConfigurationException(
      "Only one HSM backend can be enabled. Disable Azure Managed HSM or Google Cloud HSM."
    );
  }
  if (backend === KeyBackendId.SOFTWARE && (azure.enabled || google.enabled)) {
    throw new ConfigurationException(
      "KEY_BACKEND=software cannot be combined with an enabled HSM backend."
    );
  }
  if (backend === KeyBackendId.AZURE_MANAGED_HSM && !azure.enabled) {
    throw new ConfigurationException(
      "KEY_BACKEND=azure-managed-hsm requires Azure Managed HSM to be enabled."
    );
  }
  if (backend === KeyBackendId.GOOGLE_CLOUD_HSM && !google.enabled) {
    throw new ConfigurationException(
      "KEY_BACKEND=google-cloud-hsm requires Google Cloud HSM to be enabled."
    );
  }
  if (backend === KeyBackendId.AZURE_MANAGED_HSM && google.enabled) {
    throw new ConfigurationException(
      "KEY_BACKEND=azure-managed-hsm cannot be combined with Google Cloud HSM."
    );
  }
  if (backend === KeyBackendId.GOOGLE_CLOUD_HSM && azure.enabled) {
    throw new ConfigurationException(
      "KEY_BACKEND=google-cloud-hsm cannot be combined with Azure Managed HSM."
    );
  }
  if (softwareKeyAttestationEnabled && backend !== KeyBackendId.SOFTWARE) {
    throw new ConfigurationException(
      "SOFTWARE_KEY_ATTESTATION_ENABLED requires KEY_BACKEND=software."
    );
  }

  return {
    backend,
    softwareKeyAttestationEnabled,
    keyExportEnabled: !softwareKeyAttestationEnabled,
  };
}

export function assertExclusiveKeyCustody(
  env: NodeJS.ProcessEnv = process.env
): KeyCustodyConfig {
  return loadKeyCustodyConfig(env);
}

function parseEnabledFlag(
  value: string | undefined,
  name: string
): boolean {
  if (value == null || value.trim() === "") {
    return false;
  }
  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }
  throw new ConfigurationException(`Invalid ${name} "${value}". Use true/false.`);
}

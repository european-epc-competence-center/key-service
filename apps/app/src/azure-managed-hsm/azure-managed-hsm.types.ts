import type { HsmSignAlgorithm } from "../key-backends/hsm-crypto";
import type { HsmPublicJwk } from "../key-services/hsm-public-key";

/**
 * Algorithms this service uses against Azure Managed HSM for device custody.
 * Managed HSM has no Ed25519/OKP; ES256 (P-256) and PS256 (RSA-PSS) only.
 */
export type AzureManagedHsmSignAlgorithm = HsmSignAlgorithm;

export interface AzureManagedHsmConfig {
  /** When false, the module loads but the service refuses Azure calls. */
  enabled: boolean;
  /** `https://{name}.managedhsm.azure.net` — required when enabled. */
  url: string;
  /** Optional prefix for Azure key names (alphanumeric + `-`). */
  keyPrefix: string;
}

export type AzureManagedHsmPublicJwk = HsmPublicJwk;

export interface AzureManagedHsmCreatedKey {
  /** Versioned key URI (`https://…/keys/{name}/{version}`). Prefer this for sign. */
  keyId: string;
  name: string;
  version?: string;
  algorithm: AzureManagedHsmSignAlgorithm;
  publicJwk: AzureManagedHsmPublicJwk;
}

export type { KeyAttestationEvidence as AzureManagedHsmAttestationEvidence } from "../key-backends/key-backend.types";

export interface AzureManagedHsmModuleOptions {
  /**
   * Explicit enable. Defaults to env `AZURE_MANAGED_HSM_ENABLED`.
   * When omitted, enabled iff URL is set and the flag is not `"false"`.
   */
  enabled?: boolean;
  url?: string;
  keyPrefix?: string;
}

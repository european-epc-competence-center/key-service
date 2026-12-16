/**
 * Algorithms this service uses against Azure Managed HSM for device custody.
 * Managed HSM has no Ed25519/OKP; ES256 (P-256) and PS256 (RSA-PSS) only.
 */
export type AzureManagedHsmSignAlgorithm = "ES256" | "PS256";

export interface AzureManagedHsmConfig {
  /** When false, the module loads but the service refuses Azure calls. */
  enabled: boolean;
  /** `https://{name}.managedhsm.azure.net` — required when enabled. */
  url: string;
  /** Optional prefix for Azure key names (alphanumeric + `-`). */
  keyPrefix: string;
}

export interface AzureManagedHsmPublicJwk {
  kty: "EC" | "RSA";
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
}

export interface AzureManagedHsmCreatedKey {
  /** Versioned key URI (`https://…/keys/{name}/{version}`). Prefer this for sign. */
  keyId: string;
  name: string;
  version?: string;
  algorithm: AzureManagedHsmSignAlgorithm;
  publicJwk: AzureManagedHsmPublicJwk;
}

export interface AzureManagedHsmAttestationEvidence {
  key: {
    kid?: string;
    kty?: string;
    keyOps?: string[];
    crv?: string;
    x?: string;
    y?: string;
    n?: string;
    e?: string;
  };
  attributes: {
    enabled?: boolean;
    created?: string | Date | null;
    updated?: string | Date | null;
    version?: string;
    attestation?: {
      version?: string;
      certificatePemFile?: string;
      privateKeyAttestation?: string;
      publicKeyAttestation?: string;
    };
  };
}

export interface AzureManagedHsmModuleOptions {
  /**
   * Explicit enable. Defaults to env `AZURE_MANAGED_HSM_ENABLED`.
   * When omitted, enabled iff URL is set and the flag is not `"false"`.
   */
  enabled?: boolean;
  url?: string;
  keyPrefix?: string;
}

import type { TokenCredential } from "@azure/identity";
import type { CryptographyClient, KeyClient } from "@azure/keyvault-keys";

export const AZURE_MANAGED_HSM_CONFIG = Symbol("AZURE_MANAGED_HSM_CONFIG");

/** Optional override (tests / custom credential). Default: `DefaultAzureCredential`. */
export const AZURE_MANAGED_HSM_CREDENTIAL = Symbol(
  "AZURE_MANAGED_HSM_CREDENTIAL"
);

/** Optional override (tests). Default: lazy `KeyClient` from config URL. */
export const AZURE_MANAGED_HSM_KEY_CLIENT = Symbol(
  "AZURE_MANAGED_HSM_KEY_CLIENT"
);

/**
 * Optional override (tests). Default: `new CryptographyClient(keyId, credential)`.
 */
export const AZURE_MANAGED_HSM_CRYPTO_FACTORY = Symbol(
  "AZURE_MANAGED_HSM_CRYPTO_FACTORY"
);

/** Managed HSM data-plane host suffix (not `*.vault.azure.net`). */
export const AZURE_MANAGED_HSM_HOST_SUFFIX = "managedhsm.azure.net";

/** Azure key names: alphanumeric and hyphen only. */
export const AZURE_KEY_NAME_PREFIX_PATTERN = /^[A-Za-z0-9-]*$/;

/** Managed HSM key type for ES256 custody. */
export const AZURE_HSM_KEY_TYPE_EC = "EC-HSM";

/** Managed HSM key type for PS256 custody. */
export const AZURE_HSM_KEY_TYPE_RSA = "RSA-HSM";

/** P-256 curve name used for ES256 Managed HSM keys. */
export const AZURE_HSM_CURVE_P256 = "P-256";

export const AZURE_HSM_SIGN_VERIFY_OPS = ["sign", "verify"] as const;

export type AzureManagedHsmCryptoFactory = (
  keyId: string,
  credential: TokenCredential
) => CryptographyClient;

export type { TokenCredential, KeyClient, CryptographyClient };

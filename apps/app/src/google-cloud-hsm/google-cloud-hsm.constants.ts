import { GoogleCloudHsmKmsClient } from "./google-cloud-hsm.types";

export const GOOGLE_CLOUD_HSM_CONFIG = Symbol("GOOGLE_CLOUD_HSM_CONFIG");

/** Optional override (tests). Default: lazy `KeyManagementServiceClient`. */
export const GOOGLE_CLOUD_HSM_KMS_CLIENT = Symbol(
  "GOOGLE_CLOUD_HSM_KMS_CLIENT"
);

/** Cloud KMS cryptoKeyId: 1–63 chars of letters, digits, `_`, `-`. */
export const GOOGLE_CLOUD_HSM_KEY_ID_PATTERN = /^[a-zA-Z0-9_-]{1,63}$/;

/** Prefix may be empty; otherwise the same alphabet as cryptoKeyId. */
export const GOOGLE_CLOUD_HSM_KEY_PREFIX_PATTERN = /^[a-zA-Z0-9_-]*$/;

export const GOOGLE_CLOUD_HSM_ALGORITHMS = {
  ES256: "EC_SIGN_P256_SHA256",
  PS256: "RSA_SIGN_PSS_4096_SHA256",
} as const;

export type { GoogleCloudHsmKmsClient };

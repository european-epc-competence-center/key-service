import { createHash } from "crypto";
import {
  KeyException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { SignatureType } from "../types/key-types.enum";

export const SHA256_DIGEST_BYTES = 32;
export const HSM_SIGN_VERIFY_OPS = ["sign", "verify"] as const;
export type HsmSignAlgorithm = "ES256" | "PS256";

export function sha256Digest(bytes: Uint8Array | Buffer | string): Buffer {
  const input =
    typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  return createHash("sha256").update(input).digest();
}

export function assertSha256Digest(
  digest: Uint8Array | Buffer,
  vendor: string,
  algorithm: string
): void {
  if (digest.length !== SHA256_DIGEST_BYTES) {
    throw new KeyException(
      `${vendor} ${algorithm} expects a ${SHA256_DIGEST_BYTES}-byte SHA-256 digest, got ${digest.length} bytes`
    );
  }
}

/** Stable HSM key name: optional prefix plus the first 32 hex chars of SHA-256(identifier). */
export function hsmKeyNameHash(identifier: string, prefix: string): string {
  const hash = createHash("sha256").update(identifier).digest("hex").slice(0, 32);
  return `${prefix}${hash}`;
}

export function hsmSignAlgorithm(
  signatureType: SignatureType
): HsmSignAlgorithm {
  return signatureType === SignatureType.ES256 ? "ES256" : "PS256";
}

export function requireHsmSignatureType(signatureType: SignatureType): void {
  if (
    signatureType !== SignatureType.ES256 &&
    signatureType !== SignatureType.PS256
  ) {
    throw new UnsupportedException(`Unsupported key type: ${signatureType}`);
  }
}

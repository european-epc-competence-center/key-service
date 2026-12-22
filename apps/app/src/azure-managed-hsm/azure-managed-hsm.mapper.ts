import type { KeyVaultKey } from "@azure/keyvault-keys";
import { KeyException } from "../types/custom-exceptions";
import {
  AzureManagedHsmAttestationEvidence,
  AzureManagedHsmPublicJwk,
  AzureManagedHsmSignAlgorithm,
} from "./azure-managed-hsm.types";

/** Azure JsonWebKey coordinates → JOSE/base64url public JWK (no private fields). */
export function azureKeyToPublicJwk(
  key: KeyVaultKey
): AzureManagedHsmPublicJwk {
  if (!key.key) {
    throw new KeyException(
      "Azure key response did not include public key parameters"
    );
  }
  const jwk = key.key;
  const kty = String(jwk.kty || key.keyType || "");

  if (isEcKeyType(kty)) {
    const x = bytesToBase64Url(jwk.x);
    const y = bytesToBase64Url(jwk.y);
    if (!x || !y) {
      throw new KeyException("Azure EC key is missing x/y coordinates");
    }
    return {
      kty: "EC",
      crv: String(jwk.crv || "P-256"),
      x,
      y,
    };
  }

  if (isRsaKeyType(kty)) {
    const n = bytesToBase64Url(jwk.n);
    const e = bytesToBase64Url(jwk.e);
    if (!n || !e) {
      throw new KeyException("Azure RSA key is missing n/e parameters");
    }
    return { kty: "RSA", n, e };
  }

  throw new KeyException(`Unsupported Azure key type: ${key.keyType}`);
}

/**
 * Convert Azure KeyVaultKey attestation payload into plain JSON-safe evidence
 * suitable for storage and hand-out to wallet providers.
 */
export function serializeKeyAttestation(
  key: KeyVaultKey
): AzureManagedHsmAttestationEvidence {
  const props = key.properties as KeyVaultKey["properties"] & {
    attestation?: {
      certificatePemFile?: Uint8Array;
      privateKeyAttestation?: Uint8Array;
      publicKeyAttestation?: Uint8Array;
      version?: string;
    };
  };
  const attestation = props.attestation;

  return {
    key: {
      kid: key.id,
      kty: key.keyType,
      keyOps: key.keyOperations,
      ...(key.key
        ? {
            crv: key.key.crv,
            x: bytesToBase64Url(key.key.x),
            y: bytesToBase64Url(key.key.y),
            n: bytesToBase64Url(key.key.n),
            e: bytesToBase64Url(key.key.e),
          }
        : {}),
    },
    attributes: {
      enabled: props.enabled,
      created: toIsoOrValue(props.createdOn),
      updated: toIsoOrValue(props.updatedOn),
      version: props.version,
      attestation: attestation
        ? {
            version: attestation.version,
            certificatePemFile: bytesToBase64Url(
              attestation.certificatePemFile
            ),
            privateKeyAttestation: bytesToBase64Url(
              attestation.privateKeyAttestation
            ),
            publicKeyAttestation: bytesToBase64Url(
              attestation.publicKeyAttestation
            ),
          }
        : undefined,
    },
  };
}

/**
 * Map a Managed HSM key to the JOSE algorithm this service will use for sign.
 * Only P-256 EC and RSA are supported for custody in this module.
 */
export function inferSignAlgorithm(
  key: KeyVaultKey
): AzureManagedHsmSignAlgorithm {
  const kty = String(key.keyType || key.key?.kty || "");
  if (isEcKeyType(kty)) {
    const curve = String(key.key?.crv || "P-256");
    if (curve !== "P-256") {
      throw new KeyException(
        `Unsupported EC curve "${curve}" for Managed HSM custody (only P-256 / ES256)`
      );
    }
    return "ES256";
  }
  if (isRsaKeyType(kty)) {
    return "PS256";
  }
  throw new KeyException(`Cannot infer sign algorithm for key type ${kty}`);
}

export function bytesToBase64Url(
  value: Uint8Array | Buffer | string | undefined | null
): string | undefined {
  if (value == null) {
    return undefined;
  }
  if (typeof value === "string") {
    return value;
  }
  return Buffer.from(value)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function isEcKeyType(kty: string): boolean {
  return kty === "EC" || kty.startsWith("EC");
}

function isRsaKeyType(kty: string): boolean {
  return kty === "RSA" || kty.startsWith("RSA");
}

function toIsoOrValue(
  value: Date | undefined
): string | Date | null | undefined {
  if (value == null) {
    return value;
  }
  return typeof value.toISOString === "function" ? value.toISOString() : value;
}

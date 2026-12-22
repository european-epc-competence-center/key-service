import { createPublicKey } from "crypto";
import { KeyException } from "../types/custom-exceptions";
import {
  GoogleCloudHsmAttestationEvidence,
  GoogleCloudHsmPublicJwk,
  GoogleCloudHsmSignAlgorithm,
} from "./google-cloud-hsm.types";
import { GOOGLE_CLOUD_HSM_ALGORITHMS } from "./google-cloud-hsm.constants";

const P1363_SCALAR_BYTES = 32;

export function bytesToBase64Url(
  value: Uint8Array | Buffer | string | undefined | null
): string | undefined {
  if (value == null) {
    return undefined;
  }
  if (typeof value === "string") {
    return Buffer.from(value, "utf8")
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  }
  return Buffer.from(value)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/** PEM SubjectPublicKeyInfo from Cloud KMS `getPublicKey` → public JWK. */
export function pemToPublicJwk(pem: string): GoogleCloudHsmPublicJwk {
  let jwk: {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
    n?: string;
    e?: string;
  };
  try {
    jwk = createPublicKey(pem).export({ format: "jwk" }) as typeof jwk;
  } catch {
    throw new KeyException("Google Cloud HSM public key PEM is invalid");
  }
  if (jwk.kty === "EC") {
    if (!jwk.x || !jwk.y) {
      throw new KeyException("Google Cloud HSM EC public key is missing x/y");
    }
    return { kty: "EC", crv: jwk.crv || "P-256", x: jwk.x, y: jwk.y };
  }
  if (jwk.kty === "RSA") {
    if (!jwk.n || !jwk.e) {
      throw new KeyException("Google Cloud HSM RSA public key is missing n/e");
    }
    return { kty: "RSA", n: jwk.n, e: jwk.e };
  }
  throw new KeyException(
    `Unsupported Google Cloud HSM public key type: ${jwk.kty}`
  );
}

export function inferSignAlgorithm(
  algorithm: string | number | null | undefined,
  publicJwk: GoogleCloudHsmPublicJwk
): GoogleCloudHsmSignAlgorithm {
  const name = String(algorithm ?? "");
  if (
    name === GOOGLE_CLOUD_HSM_ALGORITHMS.ES256 ||
    name === "ec-sign-p256-sha256"
  ) {
    return "ES256";
  }
  if (
    name === GOOGLE_CLOUD_HSM_ALGORITHMS.PS256 ||
    name === "rsa-sign-pss-4096-sha256"
  ) {
    return "PS256";
  }
  if (publicJwk.kty === "EC") {
    if ((publicJwk.crv || "P-256") !== "P-256") {
      throw new KeyException(
        `Unsupported EC curve "${publicJwk.crv}" for Google Cloud HSM (only P-256 / ES256)`
      );
    }
    return "ES256";
  }
  if (publicJwk.kty === "RSA") {
    return "PS256";
  }
  throw new KeyException("Cannot infer Google Cloud HSM sign algorithm");
}

/**
 * Cloud KMS returns ECDSA signatures as DER. JWT and Data Integrity paths
 * expect IEEE P1363 `r||s` (64 bytes for P-256), matching Azure ES256.
 */
export function derToP1363(der: Uint8Array): Buffer {
  if (der.length === P1363_SCALAR_BYTES * 2) {
    return Buffer.from(der);
  }
  if (der.length < 8 || der[0] !== 0x30) {
    throw new KeyException("Google ES256 signature is not a DER ECDSA value");
  }
  let offset = 2;
  if (der[1] & 0x80) {
    offset = 2 + (der[1] & 0x7f);
  }
  const r = readDerInteger(der, offset);
  const s = readDerInteger(der, r.next);
  const out = Buffer.alloc(P1363_SCALAR_BYTES * 2);
  writeScalar(r.value, out, 0);
  writeScalar(s.value, out, P1363_SCALAR_BYTES);
  return out;
}

export function versionFromGoogleKeyId(keyId: string | null): string | undefined {
  if (!keyId) {
    return undefined;
  }
  const parts = keyId.split("/").filter(Boolean);
  const marker = parts.lastIndexOf("cryptoKeyVersions");
  if (marker < 0 || marker === parts.length - 1) {
    return undefined;
  }
  return parts[marker + 1];
}

export function serializeGoogleAttestation(input: {
  keyId: string;
  publicJwk: GoogleCloudHsmPublicJwk;
  version?: string;
  created?: string | null;
  attestation?: {
    format?: string | number | null;
    content?: Uint8Array | Buffer | string | null;
    certChains?: {
      caviumCerts?: string[] | null;
      googleCardCerts?: string[] | null;
      googlePartitionCerts?: string[] | null;
    } | null;
  } | null;
}): GoogleCloudHsmAttestationEvidence {
  const chains = input.attestation?.certChains;
  const pem = [
    ...(chains?.googlePartitionCerts ?? []),
    ...(chains?.googleCardCerts ?? []),
    ...(chains?.caviumCerts ?? []),
  ].join("");
  const content = attestationContentBytes(input.attestation?.content);

  return {
    key: {
      kid: input.keyId,
      kty: input.publicJwk.kty,
      keyOps: ["sign", "verify"],
      crv: input.publicJwk.crv,
      x: input.publicJwk.x,
      y: input.publicJwk.y,
      n: input.publicJwk.n,
      e: input.publicJwk.e,
    },
    attributes: {
      enabled: true,
      created: input.created ?? null,
      version: input.version,
      attestation: {
        version: String(input.attestation?.format ?? "GOOGLE-CLOUD-HSM"),
        certificatePemFile: pem ? bytesToBase64Url(pem) : undefined,
        privateKeyAttestation: content
          ? bytesToBase64Url(content)
          : undefined,
        publicKeyAttestation: content
          ? bytesToBase64Url(content)
          : undefined,
      },
    },
  };
}

/** Castagnoli CRC32C, as required by Cloud KMS integrity fields. */
export function crc32c(data: Uint8Array | string): number {
  const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0x82f63b78 & mask);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function readDerInteger(
  der: Uint8Array,
  offset: number
): { value: Uint8Array; next: number } {
  if (der[offset] !== 0x02) {
    throw new KeyException("Google ES256 signature has a malformed integer");
  }
  const length = der[offset + 1];
  const start = offset + 2;
  const end = start + length;
  if (end > der.length) {
    throw new KeyException("Google ES256 signature is truncated");
  }
  return { value: der.subarray(start, end), next: end };
}

function writeScalar(value: Uint8Array, out: Buffer, offset: number): void {
  let bytes = value;
  while (bytes.length > 1 && bytes[0] === 0x00) {
    bytes = bytes.subarray(1);
  }
  if (bytes.length > P1363_SCALAR_BYTES) {
    throw new KeyException("Google ES256 signature scalar is too long");
  }
  out.set(bytes, offset + (P1363_SCALAR_BYTES - bytes.length));
}

function attestationContentBytes(
  content: Uint8Array | Buffer | string | null | undefined
): Buffer | undefined {
  if (content == null) {
    return undefined;
  }
  if (typeof content === "string") {
    return Buffer.from(content, "base64");
  }
  return Buffer.from(content);
}

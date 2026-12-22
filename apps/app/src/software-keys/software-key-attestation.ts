import { Injectable } from "@nestjs/common";
import * as crypto from "crypto";
import { SignatureType } from "../types/key-types.enum";
import {
  ConfigurationException,
  KeyException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { KeyAttestationEvidence } from "../key-backends/key-backend.types";
import { SecretService } from "../key-services/secret.service";
import {
  attestationKeyFromSeed,
  InvalidAttestationSeedError,
  SoftwareAttestationSigningKey,
} from "./software-attestation-certificate";
import {
  p1363ToDer,
  signDeterministicP256,
} from "./software-attestation-sign";

// @ts-ignore
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
// @ts-ignore
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
// @ts-ignore
import * as RsaMultikey from "@eecc/rsa-multikey";

/**
 * Software-mode key attestation uses the same evidence object Azure Managed
 * HSM returns: public key fields plus `certificatePemFile`,
 * `privateKeyAttestation`, and `publicKeyAttestation`.
 *
 * The signing key is P-256, derived with HKDF from the mounted signing secret
 * alone (not mixed with caller secrets). Each blob is canonical JSON followed
 * by a 64-byte P-1363 SHA-256 ECDSA signature. `version` is `EECC-SW-1`.
 * The certificate is self-signed by that derived key. It is not a Marvell or
 * Microsoft hardware attestation.
 */
export const SOFTWARE_KEY_ATTESTATION_VERSION = "EECC-SW-1";

const ATTESTATION_KEY_INFO = "software-key-attestation-signing-key-v1";
const SIGNATURE_SIZE = 64;
const KEY_OPS = ["sign", "verify"];

export interface AttestationPublicJwk {
  kty: "EC" | "RSA" | "OKP";
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
}

export interface SoftwareAttestationStatement {
  version: string;
  purpose: "private-key" | "public-key";
  backend: "software";
  kid: string;
  signatureType: string;
  keyOps: string[];
  /** False while software attestation is enabled, because `/export` is refused. */
  exportable: boolean;
  created: string;
  issuedAt: string;
  publicKey: AttestationPublicJwk;
}

export interface SoftwareKeyAttestationInput {
  kid: string;
  signatureType: string;
  publicKeyMultibase: string;
  created: Date | string;
  /** Stable key version stored on `attributes.version` (the row id). */
  version: string;
  issuedAt: Date;
}

@Injectable()
export class SoftwareKeyAttestationService {
  private signingKey: SoftwareAttestationSigningKey | undefined;

  constructor(private readonly secretService: SecretService) {}

  async attest(
    input: SoftwareKeyAttestationInput
  ): Promise<KeyAttestationEvidence> {
    const publicKey = await publicKeyFromMultibase(
      input.kid,
      input.signatureType,
      input.publicKeyMultibase
    );
    const created = requireDate(input.created, "created");
    const issuedAt = requireDate(input.issuedAt, "issuedAt");
    if (!input.version) {
      throw new KeyException("Software key attestation requires a key version");
    }
    const { privateKey, certificatePem } = this.signingMaterial();
    const { kty, ...fields } = publicKey;
    const shared: Omit<SoftwareAttestationStatement, "purpose"> = {
      version: SOFTWARE_KEY_ATTESTATION_VERSION,
      backend: "software",
      kid: input.kid,
      signatureType: input.signatureType,
      keyOps: [...KEY_OPS],
      exportable: false,
      created: created.toISOString(),
      issuedAt: issuedAt.toISOString(),
      publicKey,
    };
    return {
      key: {
        kid: input.kid,
        kty,
        keyOps: [...KEY_OPS],
        ...fields,
      },
      attributes: {
        enabled: true,
        created: shared.created,
        updated: shared.issuedAt,
        version: input.version,
        attestation: {
          version: SOFTWARE_KEY_ATTESTATION_VERSION,
          certificatePemFile: Buffer.from(certificatePem, "utf8").toString(
            "base64url"
          ),
          privateKeyAttestation: signStatement(privateKey, {
            ...shared,
            purpose: "private-key",
          }).toString("base64url"),
          publicKeyAttestation: signStatement(privateKey, {
            ...shared,
            purpose: "public-key",
          }).toString("base64url"),
        },
      },
    };
  }

  private signingMaterial(): SoftwareAttestationSigningKey {
    if (this.signingKey) {
      return this.signingKey;
    }
    for (let counter = 0; counter < 8; counter += 1) {
      const info =
        counter === 0 ? ATTESTATION_KEY_INFO : `${ATTESTATION_KEY_INFO}.${counter}`;
      const seed = this.secretService.deriveMountedSecret(info, 32);
      try {
        this.signingKey = attestationKeyFromSeed(seed);
        return this.signingKey;
      } catch (error) {
        if (!(error instanceof InvalidAttestationSeedError)) {
          throw error;
        }
      } finally {
        seed.fill(0);
      }
    }
    throw new ConfigurationException(
      "Could not derive a P-256 software attestation signing key"
    );
  }
}

/**
 * Verify one software attestation blob with the PEM certificate from
 * `certificatePemFile` (base64url-decoded). Rejects a bad signature or an
 * unexpected statement version.
 */
export function verifySoftwareAttestationBlob(
  blob: Buffer,
  certificatePem: string
): SoftwareAttestationStatement {
  if (blob.length <= SIGNATURE_SIZE) {
    throw new KeyException("Software key attestation blob is truncated");
  }
  const payload = blob.subarray(0, blob.length - SIGNATURE_SIZE);
  const signature = p1363ToDer(blob.subarray(-SIGNATURE_SIZE));
  let certificate: crypto.X509Certificate;
  try {
    certificate = new crypto.X509Certificate(certificatePem);
  } catch {
    throw new KeyException("Software key attestation certificate is not valid");
  }
  const valid = crypto.verify(
    "sha256",
    payload,
    certificate.publicKey,
    signature
  );
  if (!valid) {
    throw new KeyException("Software key attestation signature is invalid");
  }
  return parseStatement(payload);
}

interface MultikeySuite {
  from(multikey: object): Promise<object>;
  toJwk(options: {
    keyPair: object;
    secretKey: boolean;
  }): Promise<Record<string, unknown>>;
}

function suiteFor(signatureType: string): MultikeySuite {
  switch (signatureType) {
    case SignatureType.ED25519_2020:
      return Ed25519Multikey as MultikeySuite;
    case SignatureType.ES256:
      return EcdsaMultikey as MultikeySuite;
    case SignatureType.PS256:
      return RsaMultikey as MultikeySuite;
    default:
      throw new UnsupportedException(
        `Unsupported signature type ${signatureType} for software key attestation`
      );
  }
}

async function publicKeyFromMultibase(
  kid: string,
  signatureType: string,
  publicKeyMultibase: string
): Promise<AttestationPublicJwk> {
  const suite = suiteFor(signatureType);
  try {
    const keyPair = await suite.from({
      type: "Multikey",
      id: kid,
      controller: kid.split("#")[0] || kid,
      publicKeyMultibase,
    });
    return publicJwkFields(
      await suite.toJwk({ keyPair, secretKey: false })
    );
  } catch (error) {
    if (
      error instanceof KeyException ||
      error instanceof UnsupportedException
    ) {
      throw error;
    }
    const detail = error instanceof Error ? error.message : "unreadable key";
    throw new KeyException(
      `Cannot read public key for software attestation: ${detail}`
    );
  }
}

function publicJwkFields(jwk: Record<string, unknown>): AttestationPublicJwk {
  const kty = jwk.kty;
  if (kty !== "EC" && kty !== "RSA" && kty !== "OKP") {
    throw new KeyException(
      `Unsupported public key type ${String(kty)} for software attestation`
    );
  }
  const out: AttestationPublicJwk = { kty };
  for (const name of ["crv", "x", "y", "n", "e"] as const) {
    const value = jwk[name];
    if (typeof value === "string" && value.length > 0) {
      out[name] = value;
    }
  }
  if ((kty === "EC" || kty === "OKP") && !out.x) {
    throw new KeyException("Public key is missing x");
  }
  if (kty === "EC" && !out.y) {
    throw new KeyException("EC public key is missing y");
  }
  if (kty === "RSA" && (!out.n || !out.e)) {
    throw new KeyException("RSA public key is missing n or e");
  }
  return out;
}

function signStatement(
  privateKey: crypto.KeyObject,
  statement: SoftwareAttestationStatement
): Buffer {
  const payload = Buffer.from(canonicalJson(statement), "utf8");
  return Buffer.concat([payload, signDeterministicP256(privateKey, payload)]);
}

function parseStatement(payload: Buffer): SoftwareAttestationStatement {
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload.toString("utf8"));
  } catch {
    throw new KeyException("Software key attestation payload is not valid JSON");
  }
  if (!isStatement(parsed)) {
    throw new KeyException("Software key attestation payload is not a statement");
  }
  return parsed;
}

function isStatement(value: unknown): value is SoftwareAttestationStatement {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const statement = value as SoftwareAttestationStatement;
  return (
    statement.version === SOFTWARE_KEY_ATTESTATION_VERSION &&
    (statement.purpose === "private-key" || statement.purpose === "public-key") &&
    statement.backend === "software" &&
    typeof statement.exportable === "boolean" &&
    typeof statement.kid === "string" &&
    typeof statement.publicKey === "object" &&
    statement.publicKey !== null
  );
}

function requireDate(value: Date | string, label: string): Date {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new KeyException(`Software key attestation ${label} is not a valid date`);
  }
  return date;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}


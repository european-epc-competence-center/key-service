import * as crypto from "crypto";
import { ConfigurationException } from "../types/custom-exceptions";
import {
  p1363ToDer,
  signDeterministicP256,
} from "./software-attestation-sign";

/** Subject CN of the self-signed software attestation certificate. */
export const SOFTWARE_ATTESTATION_CERT_CN = "key-service software attestation";

const CERT_NOT_BEFORE = new Date(Date.UTC(2026, 0, 1));
const CERT_NOT_AFTER = new Date(Date.UTC(2049, 11, 31, 23, 59, 59));

const OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_PRIME256V1 = "1.2.840.10045.3.1.7";
const OID_COMMON_NAME = "2.5.4.3";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14";

/** Thrown when an HKDF seed is not a valid P-256 scalar. Callers try the next seed. */
export class InvalidAttestationSeedError extends Error {
  constructor() {
    super("P-256 attestation seed is out of range");
    this.name = "InvalidAttestationSeedError";
  }
}

export interface SoftwareAttestationSigningKey {
  privateKey: crypto.KeyObject;
  certificatePem: string;
}

/**
 * Deterministic self-signed P-256 certificate for `seed`.
 * The same seed always produces the same certificate.
 */
export function attestationKeyFromSeed(
  seed: Buffer
): SoftwareAttestationSigningKey {
  const privateKey = p256PrivateKeyFromSeed(seed);
  const certificatePem = selfSignedCertificate(privateKey);
  const certificate = new crypto.X509Certificate(certificatePem);
  if (!certificate.verify(certificate.publicKey)) {
    throw new ConfigurationException(
      "Software attestation certificate failed its self-signature check"
    );
  }
  return { privateKey, certificatePem };
}

function p256PrivateKeyFromSeed(seed: Buffer): crypto.KeyObject {
  const ecdh = crypto.createECDH("prime256v1");
  try {
    ecdh.setPrivateKey(seed);
  } catch (error) {
    if (isInvalidSeed(error)) {
      throw new InvalidAttestationSeedError();
    }
    throw error;
  }
  const point = ecdh.getPublicKey();
  const jwk = {
    kty: "EC",
    crv: "P-256",
    d: Buffer.from(seed).toString("base64url"),
    x: point.subarray(1, 33).toString("base64url"),
    y: point.subarray(33).toString("base64url"),
  };
  return crypto.createPrivateKey({ key: jwk, format: "jwk" });
}

function selfSignedCertificate(privateKey: crypto.KeyObject): string {
  const point = publicPoint(privateKey);
  const serial = crypto
    .createHash("sha256")
    .update(point)
    .digest()
    .subarray(0, 16);
  const name = distinguishedName(SOFTWARE_ATTESTATION_CERT_CN);
  const spki = subjectPublicKeyInfo(point);
  const ski = crypto.createHash("sha1").update(point).digest();
  const tbs = derSeq(
    derExplicit(0, derInteger(Buffer.from([2]))),
    derInteger(serial),
    algorithmIdentifier(OID_ECDSA_WITH_SHA256),
    name,
    derSeq(derUtcTime(CERT_NOT_BEFORE), derUtcTime(CERT_NOT_AFTER)),
    name,
    spki,
    derExplicit(
      3,
      derSeq(
        extension(OID_BASIC_CONSTRAINTS, true, derSeq(derBoolean(false))),
        extension(OID_KEY_USAGE, true, derBitString(Buffer.from([0x80]), 7)),
        extension(OID_SUBJECT_KEY_IDENTIFIER, false, derOctetString(ski))
      )
    )
  );
  const signature = p1363ToDer(signDeterministicP256(privateKey, tbs));
  const certificate = derSeq(
    tbs,
    algorithmIdentifier(OID_ECDSA_WITH_SHA256),
    derBitString(signature, 0)
  );
  return toPem(certificate);
}

function publicPoint(privateKey: crypto.KeyObject): Buffer {
  const jwk = crypto.createPublicKey(privateKey).export({ format: "jwk" }) as {
    x: string;
    y: string;
  };
  return Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);
}

function subjectPublicKeyInfo(point: Buffer): Buffer {
  return derSeq(
    derSeq(derOid(OID_EC_PUBLIC_KEY), derOid(OID_PRIME256V1)),
    derBitString(point, 0)
  );
}

function distinguishedName(commonName: string): Buffer {
  return derSeq(
    derSet(
      derSeq(derOid(OID_COMMON_NAME), derUtf8String(commonName))
    )
  );
}

function extension(oid: string, critical: boolean, value: Buffer): Buffer {
  const parts = [derOid(oid)];
  if (critical) {
    parts.push(derBoolean(true));
  }
  parts.push(derOctetString(value));
  return derSeq(...parts);
}

function algorithmIdentifier(oid: string): Buffer {
  return derSeq(derOid(oid));
}

function toPem(der: Buffer): string {
  const body = der.toString("base64");
  const lines: string[] = [];
  for (let offset = 0; offset < body.length; offset += 64) {
    lines.push(body.slice(offset, offset + 64));
  }
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

function derSeq(...parts: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(parts));
}

function derSet(...parts: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(parts));
}

function derExplicit(tag: number, content: Buffer): Buffer {
  return derTag(0xa0 | tag, content);
}

function derOid(oid: string): Buffer {
  const parts = oid.split(".").map((part) => Number(part));
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    bytes.push(...encodeBase128(part));
  }
  return derTag(0x06, Buffer.from(bytes));
}

function encodeBase128(value: number): number[] {
  const encoded = [value & 0x7f];
  let rest = value >> 7;
  while (rest > 0) {
    encoded.unshift((rest & 0x7f) | 0x80);
    rest >>= 7;
  }
  return encoded;
}

function derInteger(value: Buffer): Buffer {
  let body = value;
  while (body.length > 1 && body[0] === 0x00 && (body[1] & 0x80) === 0) {
    body = body.subarray(1);
  }
  if ((body[0] & 0x80) !== 0) {
    body = Buffer.concat([Buffer.from([0x00]), body]);
  }
  return derTag(0x02, body);
}

function derBoolean(value: boolean): Buffer {
  return derTag(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function derBitString(payload: Buffer, unusedBits: number): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), payload]));
}

function derOctetString(payload: Buffer): Buffer {
  return derTag(0x04, payload);
}

function derUtf8String(value: string): Buffer {
  return derTag(0x0c, Buffer.from(value, "utf8"));
}

function derUtcTime(date: Date): Buffer {
  const year = String(date.getUTCFullYear() % 100).padStart(2, "0");
  const part = (value: number) => String(value).padStart(2, "0");
  const text =
    year +
    part(date.getUTCMonth() + 1) +
    part(date.getUTCDate()) +
    part(date.getUTCHours()) +
    part(date.getUTCMinutes()) +
    part(date.getUTCSeconds()) +
    "Z";
  return derTag(0x17, Buffer.from(text, "ascii"));
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derLength(length: number): Buffer {
  if (length < 0x80) {
    return Buffer.from([length]);
  }
  if (length <= 0xff) {
    return Buffer.from([0x81, length]);
  }
  if (length <= 0xffff) {
    return Buffer.from([0x82, (length >> 8) & 0xff, length & 0xff]);
  }
  throw new ConfigurationException("DER length exceeds two octets");
}

function isInvalidSeed(error: unknown): boolean {
  const code = (error as { code?: string }).code;
  return (
    code === "ERR_CRYPTO_ECDH_INVALID_PRIVATE_KEY" ||
    code === "ERR_OUT_OF_RANGE"
  );
}

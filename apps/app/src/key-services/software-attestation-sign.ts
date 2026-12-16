import * as crypto from "crypto";
import { KeyException } from "../types/custom-exceptions";

/** P-256 group order. */
const CURVE_ORDER = BigInt(
  "0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"
);
const SCALAR_BYTES = 32;

type Bytes = ReturnType<typeof Buffer.alloc>;

/**
 * SHA-256 ECDSA over P-256 with an RFC 6979 nonce.
 * Returns raw r||s (64 bytes). The same key and message always match.
 */
export function signDeterministicP256(
  privateKey: crypto.KeyObject,
  message: Uint8Array
): Bytes {
  const scalar = privateScalar(privateKey);
  try {
    const x = bytesToBigInt(scalar);
    const hash = crypto.createHash("sha256").update(message).digest();
    const nextNonce = rfc6979(x, hash);
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const k = nextNonce();
      const point = scalarMult(k);
      const r = bytesToBigInt(point.subarray(1, 33)) % CURVE_ORDER;
      const z = bytesToBigInt(hash) % CURVE_ORDER;
      const inverse = modInv(k, CURVE_ORDER);
      let s = (inverse * ((z + r * x) % CURVE_ORDER)) % CURVE_ORDER;
      if (r === 0n || s === 0n) {
        continue;
      }
      if (s > CURVE_ORDER / 2n) {
        s = CURVE_ORDER - s;
      }
      return rawSignature(r, s);
    }
  } finally {
    scalar.fill(0);
  }
  throw new KeyException("Could not produce a P-256 attestation signature");
}

/** DER form of a raw P-256 signature, for X.509 and `crypto.verify`. */
export function p1363ToDer(signature: Uint8Array): Bytes {
  if (signature.length !== SCALAR_BYTES * 2) {
    throw new KeyException(
      "Software key attestation signature has the wrong length"
    );
  }
  const body = join([
    derInteger(signature.subarray(0, SCALAR_BYTES)),
    derInteger(signature.subarray(SCALAR_BYTES)),
  ]);
  return join([Buffer.from([0x30, body.length]), body]);
}

function privateScalar(privateKey: crypto.KeyObject): Bytes {
  const jwk = privateKey.export({ format: "jwk" }) as { d?: string };
  if (!jwk.d) {
    throw new KeyException("Attestation signing key has no private scalar");
  }
  return Buffer.from(jwk.d, "base64url");
}

/**
 * RFC 6979 nonce generator. Each call continues the HMAC state, so a rejected
 * nonce (r or s of zero) is not produced again.
 */
function rfc6979(privateScalar: bigint, hash: Uint8Array): () => bigint {
  const secret = fixedBytes(privateScalar);
  const hashed = fixedBytes(bytesToBigInt(hash) % CURVE_ORDER);
  let k = Buffer.alloc(SCALAR_BYTES, 0x00);
  let v = Buffer.alloc(SCALAR_BYTES, 0x01);
  k = hmac(k, join([v, Buffer.from([0x00]), secret, hashed]));
  v = hmac(k, v);
  k = hmac(k, join([v, Buffer.from([0x01]), secret, hashed]));
  v = hmac(k, v);

  return () => {
    for (;;) {
      let produced = Buffer.alloc(0);
      while (produced.length < SCALAR_BYTES) {
        v = hmac(k, v);
        produced = join([produced, v]);
      }
      const candidate = bytesToBigInt(produced.subarray(0, SCALAR_BYTES));
      k = hmac(k, join([v, Buffer.from([0x00])]));
      v = hmac(k, v);
      if (candidate >= 1n && candidate < CURVE_ORDER) {
        return candidate;
      }
    }
  };
}

function scalarMult(scalar: bigint): Bytes {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.setPrivateKey(fixedBytes(scalar));
  return ecdh.getPublicKey();
}

function rawSignature(r: bigint, s: bigint): Bytes {
  const out = Buffer.alloc(SCALAR_BYTES * 2);
  fixedBytes(r).copy(out, 0);
  fixedBytes(s).copy(out, SCALAR_BYTES);
  return out;
}

function hmac(key: Uint8Array, data: Uint8Array): Bytes {
  const digest = crypto.createHmac("sha256", key).update(data).digest();
  const out = Buffer.alloc(digest.length);
  out.set(digest);
  return out;
}

/** Concatenate without `Buffer.concat`, whose return type does not match `Buffer.alloc`. */
function join(parts: Uint8Array[]): Bytes {
  const out = Buffer.alloc(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function fixedBytes(value: bigint): Bytes {
  const out = Buffer.alloc(SCALAR_BYTES);
  let rest = value;
  for (let index = out.length - 1; index >= 0; index -= 1) {
    out[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

function bytesToBigInt(value: Uint8Array): bigint {
  let result = 0n;
  for (const byte of value) {
    result = (result << 8n) | BigInt(byte);
  }
  return result;
}

function modInv(value: bigint, modulus: bigint): bigint {
  let result = 1n;
  let factor = value % modulus;
  let exponent = modulus - 2n;
  while (exponent > 0n) {
    if ((exponent & 1n) === 1n) {
      result = (result * factor) % modulus;
    }
    factor = (factor * factor) % modulus;
    exponent >>= 1n;
  }
  return result;
}

function derInteger(magnitude: Uint8Array): Bytes {
  let body: Uint8Array = magnitude;
  while (body.length > 1 && body[0] === 0x00) {
    body = body.subarray(1);
  }
  if ((body[0] & 0x80) !== 0) {
    body = join([Buffer.from([0x00]), body]);
  }
  return join([Buffer.from([0x02, body.length]), body]);
}

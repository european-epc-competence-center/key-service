/**
 * KeyPair types for cryptographic key management
 */

import { KeyType } from "./key-format.enum";
import { SignatureType } from "./key-types.enum";

export interface JsonWebKey {
  kty: string;
  kid?: string;
  [key: string]: any;
}

export interface ECJsonWebKey extends JsonWebKey {
  kty: "EC";
  crv: string;
  x: string;
  y: string;
}

export interface RSAJsonWebKey extends JsonWebKey {
  kty: "RSA";
  n: string;
  e: string;
  x5c?: string[];
}

export interface RawKeypair {
  publicKey: string | JsonWebKey;
  privateKey: string | JsonWebKey;
  id: string;
  controller?: string;
  keyType: KeyType;
  signatureType: SignatureType;
}

export interface KeyPair extends RawKeypair {
  signer(): Promise<{
    sign: (options: { data: string | Uint8Array }) => Promise<Uint8Array>;
  }>;

  verifier?(): Promise<{
    verify: (options: { data: Uint8Array; signature: Uint8Array }) => Promise<boolean>;
  }>;
}

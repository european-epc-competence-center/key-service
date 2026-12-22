import { SignatureType } from "../types/key-types.enum";
import { KeyType } from "../types/key-format.enum";
import {
  ECJsonWebKey,
  RSAJsonWebKey,
} from "../types/keypair.types";
import { VerificationMethod } from "../types/verification-method.types";
import { UnsupportedException } from "../types/custom-exceptions";

// @ts-ignore
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
// @ts-ignore
import * as RsaMultikey from "@eecc/rsa-multikey";

export interface HsmPublicJwk {
  kty: "EC" | "RSA";
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
}

/** Public Multikey encoding of an HSM public JWK (no private material). */
export async function publicJwkToMultibase(
  signatureType: SignatureType,
  publicJwk: HsmPublicJwk
): Promise<string> {
  const keyPair = await fromPublicJwk(signatureType, publicJwk);
  const exported = await keyPair.export({ publicKey: true });
  if (!exported.publicKeyMultibase) {
    throw new UnsupportedException(
      "HSM public key export did not return publicKeyMultibase"
    );
  }
  return exported.publicKeyMultibase;
}

export async function verificationMethodFromPublicMultibase(
  id: string,
  signatureType: SignatureType,
  keyFormat: KeyType,
  publicKeyMultibase: string
): Promise<VerificationMethod> {
  const controller = id.split("#")[0];
  if (keyFormat === KeyType.MULTIKEY) {
    return {
      id,
      type: keyFormat,
      controller,
      publicKeyMultibase,
    };
  }
  const keyPair = await fromPublicMultibase(signatureType, publicKeyMultibase);
  if (signatureType === SignatureType.ES256) {
    return {
      id,
      type: keyFormat,
      controller,
      publicKeyJwk: (await EcdsaMultikey.toJwk({
        keyPair,
        secretKey: false,
      })) as ECJsonWebKey,
    };
  }
  if (signatureType === SignatureType.PS256) {
    return {
      id,
      type: keyFormat,
      controller,
      publicKeyJwk: (await RsaMultikey.toJwk({
        keyPair,
        secretKey: false,
      })) as RSAJsonWebKey,
    };
  }
  throw new UnsupportedException(
    `Unsupported HSM signature type ${signatureType}`
  );
}

export async function verifierFromPublicMultibase(
  signatureType: SignatureType,
  publicKeyMultibase: string
): Promise<{
  verify: (options: {
    data: Uint8Array;
    signature: Uint8Array;
  }) => Promise<boolean>;
}> {
  const keyPair = await fromPublicMultibase(signatureType, publicKeyMultibase);
  return keyPair.verifier();
}

async function fromPublicJwk(
  signatureType: SignatureType,
  publicJwk: HsmPublicJwk
): Promise<{
  export: (opts: {
    publicKey: boolean;
  }) => Promise<{ publicKeyMultibase?: string }>;
}> {
  if (signatureType === SignatureType.ES256) {
    return EcdsaMultikey.fromJwk({ jwk: publicJwk }) as any;
  }
  if (signatureType === SignatureType.PS256) {
    return RsaMultikey.fromJwk({ jwk: publicJwk }) as any;
  }
  throw new UnsupportedException(
    `Unsupported HSM signature type ${signatureType}`
  );
}

async function fromPublicMultibase(
  signatureType: SignatureType,
  publicKeyMultibase: string
): Promise<{
  verifier: () => {
    verify: (options: {
      data: Uint8Array;
      signature: Uint8Array;
    }) => Promise<boolean>;
  };
}> {
  const serialized = { type: "Multikey", publicKeyMultibase };
  if (signatureType === SignatureType.ES256) {
    return EcdsaMultikey.from(serialized) as any;
  }
  if (signatureType === SignatureType.PS256) {
    return RsaMultikey.from(serialized) as any;
  }
  throw new UnsupportedException(
    `Unsupported HSM signature type ${signatureType}`
  );
}

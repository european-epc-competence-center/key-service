import { SignatureType } from "../types/key-types.enum";
import { UnsupportedException } from "../types/custom-exceptions";

// @ts-ignore
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
// @ts-ignore
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
// @ts-ignore
import * as RsaMultikey from "@eecc/rsa-multikey";

export interface SoftwareMultikeySuite {
  generate(options: {
    controller: string;
    id: string;
    curve?: string;
  }): Promise<{
    publicKeyMultibase: string;
    secretKeyMultibase: string;
  }>;
  from(multikey: object): Promise<{
    signer: () => Promise<{
      sign: (options: { data: string | Uint8Array }) => Promise<Uint8Array>;
    }>;
    verifier?: () => Promise<{
      verify: (options: {
        data: Uint8Array;
        signature: Uint8Array;
      }) => Promise<boolean>;
    }>;
  }>;
  toJwk(options: {
    keyPair: object;
    secretKey: boolean;
  }): Promise<Record<string, unknown>>;
}

/** Multikey implementation for a software signature type. */
export function softwareMultikeySuite(
  signatureType: string
): SoftwareMultikeySuite {
  switch (signatureType) {
    case SignatureType.ED25519_2020:
      return Ed25519Multikey as SoftwareMultikeySuite;
    case SignatureType.ES256:
      return EcdsaMultikey as SoftwareMultikeySuite;
    case SignatureType.PS256:
      return RsaMultikey as SoftwareMultikeySuite;
    default:
      throw new UnsupportedException(
        `Unsupported signature type ${signatureType}`
      );
  }
}

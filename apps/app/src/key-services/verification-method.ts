import { SignatureType } from "../types/key-types.enum";
import { KeyType } from "../types/key-format.enum";
import {
  ECJsonWebKey,
  RSAJsonWebKey,
} from "../types/keypair.types";
import { VerificationMethod } from "../types/verification-method.types";
import { UnsupportedException } from "../types/custom-exceptions";
import { controllerFromId } from "../utils/key-id";
import { softwareMultikeySuite } from "../software-keys/software-multikey";

/**
 * Public verification method for a stored multibase key.
 * `JsonWebKey` is converted from the public multibase; `Multikey` copies it.
 */
export async function verificationMethodFromMultibase(
  id: string,
  signatureType: SignatureType,
  keyFormat: KeyType,
  publicKeyMultibase: string
): Promise<VerificationMethod> {
  const controller = controllerFromId(id);
  if (keyFormat === KeyType.MULTIKEY) {
    return {
      id,
      type: keyFormat,
      controller,
      publicKeyMultibase,
    };
  }

  const suite = softwareMultikeySuite(signatureType);
  const keyPair = await suite.from({
    type: "Multikey",
    id,
    controller,
    publicKeyMultibase,
  });
  const publicKeyJwk = await suite.toJwk({
    keyPair,
    secretKey: false,
  });

  if (signatureType === SignatureType.PS256) {
    return {
      id,
      type: keyFormat,
      controller,
      publicKeyJwk: publicKeyJwk as RSAJsonWebKey,
    };
  }
  if (
    signatureType === SignatureType.ED25519_2020 ||
    signatureType === SignatureType.ES256
  ) {
    return {
      id,
      type: keyFormat,
      controller,
      publicKeyJwk: publicKeyJwk as ECJsonWebKey,
    };
  }
  throw new UnsupportedException(
    `Unsupported signature type ${signatureType}`
  );
}

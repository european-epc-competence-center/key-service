import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { verifierFromPublicMultibase } from "../key-services/hsm-public-key";
import {
  KeyException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { KeyType } from "../types/key-format.enum";
import { KeyPair } from "../types/keypair.types";
import { SignatureType } from "../types/key-types.enum";

/**
 * Build a KeyPair whose signer hashes the message and asks the HSM to sign.
 * Private material stays in the HSM (`privateKey` is empty).
 */
export async function hsmKeyPairFromAuthorized(
  authorized: AuthorizedKeyMaterial,
  publicIdentifier: string,
  sign: (
    algorithm: "ES256" | "PS256",
    bytes: Uint8Array
  ) => Promise<Uint8Array>
): Promise<KeyPair> {
  const { row, publicKey } = authorized;
  if (typeof publicKey !== "string" || publicKey.length === 0) {
    throw new KeyException(
      `HSM key for identifier ${publicIdentifier} has no public key`
    );
  }
  const signatureType = row.signatureType as SignatureType;
  if (
    signatureType !== SignatureType.ES256 &&
    signatureType !== SignatureType.PS256
  ) {
    throw new UnsupportedException(
      `Unsupported HSM signature type ${signatureType}`
    );
  }
  const algorithm = signatureType === SignatureType.ES256 ? "ES256" : "PS256";

  return {
    id: publicIdentifier,
    controller: publicIdentifier.split("#")[0],
    publicKey,
    privateKey: "",
    keyType: row.keyType as KeyType,
    signatureType,
    signer: async () => ({
      sign: async ({ data }) => {
        const bytes =
          typeof data === "string" ? new TextEncoder().encode(data) : data;
        return sign(algorithm, bytes);
      },
    }),
    verifier: () => verifierFromPublicMultibase(signatureType, publicKey),
  };
}

export function hsmSupports(signatureType: SignatureType): boolean {
  return (
    signatureType === SignatureType.ES256 ||
    signatureType === SignatureType.PS256
  );
}

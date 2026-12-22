import { Injectable } from "@nestjs/common";
import { SignatureType } from "../types/key-types.enum";
import { KeyPair } from "../types/keypair.types";
import { KeyType } from "../types/key-format.enum";
import { UnsupportedException } from "../types/custom-exceptions";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyException } from "../types/custom-exceptions";
import { controllerFromId } from "../utils/key-id";
import { softwareMultikeySuite } from "./software-multikey";

export interface SoftwareGeneratedKey {
  publicKeyMultibase: string;
  privateKeyMultibase: string;
}

/**
 * Local multikey generate and unlock. Private material stays in process
 * only after KeyStorageService decrypts it with the caller secrets.
 */
@Injectable()
export class SoftwareKeyService {
  supports(signatureType: SignatureType): boolean {
    return (
      signatureType === SignatureType.ED25519_2020 ||
      signatureType === SignatureType.ES256 ||
      signatureType === SignatureType.PS256
    );
  }

  async generate(
    signatureType: SignatureType,
    identifier: string
  ): Promise<SoftwareGeneratedKey> {
    if (!this.supports(signatureType)) {
      throw new UnsupportedException(`Unsupported key type: ${signatureType}`);
    }
    const suite = softwareMultikeySuite(signatureType);
    const keyPair = await suite.generate({
      controller: controllerFromId(identifier),
      id: identifier,
      ...(signatureType === SignatureType.ES256 ? { curve: "P-256" } : {}),
    });
    return {
      publicKeyMultibase: keyPair.publicKeyMultibase,
      privateKeyMultibase: keyPair.secretKeyMultibase,
    };
  }

  async toKeyPair(
    authorized: AuthorizedKeyMaterial,
    publicIdentifier: string
  ): Promise<KeyPair> {
    const { row, publicKey, privateKey } = authorized;
    if (typeof publicKey !== "string" || typeof privateKey !== "string") {
      throw new KeyException(
        `Failed to decrypt key for identifier: ${publicIdentifier}`
      );
    }
    const storedKey = {
      id: publicIdentifier,
      controller: controllerFromId(publicIdentifier),
      publicKey,
      privateKey,
      keyType: row.keyType as KeyType,
      signatureType: row.signatureType as SignatureType,
    };
    if (!this.supports(storedKey.signatureType)) {
      throw new UnsupportedException(
        `Unsupported signature type ${storedKey.signatureType} for key type ${storedKey.keyType}`
      );
    }
    const suite = softwareMultikeySuite(storedKey.signatureType);
    const unlocked = await suite.from({
      type: "Multikey",
      id: storedKey.id,
      controller: storedKey.controller,
      publicKeyMultibase: storedKey.publicKey,
      secretKeyMultibase: storedKey.privateKey,
    });
    return {
      ...storedKey,
      signer: unlocked.signer,
      verifier: unlocked.verifier,
    };
  }
}

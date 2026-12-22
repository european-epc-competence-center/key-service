import { Injectable } from "@nestjs/common";
import { SignatureType } from "../types/key-types.enum";
import { KeyPair } from "../types/keypair.types";
import { KeyType } from "../types/key-format.enum";
import { UnsupportedException } from "../types/custom-exceptions";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyException } from "../types/custom-exceptions";

// @ts-ignore
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
// @ts-ignore
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
// @ts-ignore
import * as RsaMultikey from "@eecc/rsa-multikey";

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
    if (signatureType === SignatureType.ED25519_2020) {
      const keyPair = await Ed25519Multikey.generate({
        controller: identifier.split("#")[0],
        id: identifier,
      });
      return {
        publicKeyMultibase: keyPair.publicKeyMultibase,
        privateKeyMultibase: keyPair.secretKeyMultibase,
      };
    }
    if (signatureType === SignatureType.ES256) {
      const keyPair = await EcdsaMultikey.generate({
        curve: "P-256",
        controller: identifier.split("#")[0],
        id: identifier,
      });
      return {
        publicKeyMultibase: keyPair.publicKeyMultibase,
        privateKeyMultibase: keyPair.secretKeyMultibase,
      };
    }
    if (signatureType === SignatureType.PS256) {
      const keyPair = (await RsaMultikey.generate({
        controller: identifier.split("#")[0],
        id: identifier,
      })) as { publicKeyMultibase: string; secretKeyMultibase: string };
      return {
        publicKeyMultibase: keyPair.publicKeyMultibase,
        privateKeyMultibase: keyPair.secretKeyMultibase,
      };
    }
    throw new UnsupportedException(`Unsupported key type: ${signatureType}`);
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
      controller: publicIdentifier.split("#")[0],
      publicKey,
      privateKey,
      keyType: row.keyType as KeyType,
      signatureType: row.signatureType as SignatureType,
    };
    if (storedKey.signatureType === SignatureType.ED25519_2020) {
      const ed25519Key = await Ed25519Multikey.from({
        type: "Multikey",
        id: storedKey.id,
        controller: storedKey.controller,
        publicKeyMultibase: storedKey.publicKey,
        secretKeyMultibase: storedKey.privateKey,
      });
      return {
        ...storedKey,
        signer: ed25519Key.signer,
        verifier: ed25519Key.verifier,
      };
    }
    if (storedKey.signatureType === SignatureType.ES256) {
      const ecdsaKey = await EcdsaMultikey.from({
        type: "Multikey",
        id: storedKey.id,
        controller: storedKey.controller,
        publicKeyMultibase: storedKey.publicKey,
        secretKeyMultibase: storedKey.privateKey,
      });
      return {
        ...storedKey,
        signer: ecdsaKey.signer,
        verifier: ecdsaKey.verifier,
      };
    }
    if (storedKey.signatureType === SignatureType.PS256) {
      const rsaKey = (await RsaMultikey.from({
        type: "Multikey",
        id: storedKey.id,
        controller: storedKey.controller,
        publicKeyMultibase: storedKey.publicKey,
        secretKeyMultibase: storedKey.privateKey,
      })) as { signer: KeyPair["signer"]; verifier?: KeyPair["verifier"] };
      return {
        ...storedKey,
        signer: rsaKey.signer,
        verifier: rsaKey.verifier,
      };
    }
    throw new UnsupportedException(
      `Unsupported signature type ${storedKey.signatureType} for key type ${storedKey.keyType}`
    );
  }
}

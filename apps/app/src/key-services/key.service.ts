import { Injectable } from "@nestjs/common";
import { SignatureType } from "../types/key-types.enum";
import {
  KeyPair,
  ECJsonWebKey,
  RSAJsonWebKey,
} from "../types/keypair.types";

// @ts-ignore
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
// @ts-ignore
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
// @ts-ignore
import * as RsaMultikey from "@eecc/rsa-multikey";
import { VerificationMethod } from "../types/verification-method.types";
import {
  KeyAttestationResponse,
  KeyResponse,
} from "../types/request.types";
import { KeyStorageService } from "./key-storage.service";
import { KeyExportService, KEY_EXPORT_VERSION } from "./key-export.service";
import { KeyType } from "../types";
import { KeyBackendId } from "../types/key-backend.enum";
import {
  KeyException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { loadKeyCustodyConfig } from "../config/key-backend.config";
import { verificationMethodFromPublicMultibase } from "./hsm-public-key";
import { KeyBackendRegistry } from "../key-backends/key-backend.registry";
import { KeyAttestationEvidence } from "../key-backends/key-backend.types";

@Injectable()
export class KeyService {
  constructor(
    private readonly keyStorageService: KeyStorageService,
    private readonly keyExportService: KeyExportService,
    private readonly keyBackends: KeyBackendRegistry
  ) {}

  async generateKeyPair(
    keyType: SignatureType,
    keyFormat: KeyType,
    identifier: string,
    secrets: string[]
  ): Promise<VerificationMethod> {
    if (!secrets || secrets.length === 0) {
      throw new Error("At least one secret must be provided");
    }
    const backend = this.keyBackends.forGenerate();
    if (!backend.supports(keyType)) {
      if (
        backend.id !== KeyBackendId.SOFTWARE &&
        keyType === SignatureType.ED25519_2020
      ) {
        throw new UnsupportedException(
          "HSM backends support ES256 and PS256 only; use the software backend for Ed25519"
        );
      }
      throw new UnsupportedException(`Unsupported key type: ${keyType}`);
    }

    const created = await backend.generate(keyType, identifier);
    let storedId = identifier;
    if (!storedId.split("#")[1]) {
      storedId = `${identifier}#${created.publicKeyMultibase}`;
    }

    if (backend.id === KeyBackendId.SOFTWARE) {
      if (!created.privateKeyMultibase) {
        throw new KeyException(
          `Software key for identifier ${identifier} is missing private key material`
        );
      }
      await this.keyStorageService.storeKey(
        storedId,
        keyType,
        keyFormat,
        created.privateKeyMultibase,
        created.publicKeyMultibase,
        secrets
      );
      return await this.toVerificationMethod(
        storedId,
        keyType,
        keyFormat,
        created.publicKeyMultibase,
        created.privateKeyMultibase
      );
    }

    await this.keyStorageService.storeHsmKey({
      identifier: storedId,
      signatureType: keyType,
      keyType: keyFormat,
      publicKey: created.publicKeyMultibase,
      secrets,
      backend: backend.id,
      azureKeyId: created.azureKeyId,
      azureKeyName: created.azureKeyName,
      googleKeyId: created.googleKeyId,
      googleKeyName: created.googleKeyName,
    });
    return verificationMethodFromPublicMultibase(
      storedId,
      keyType,
      keyFormat,
      created.publicKeyMultibase
    );
  }

  async getKeyPair(
    identifier: string,
    secrets: string[],
    publicIdentifier: string = identifier
  ): Promise<KeyPair> {
    if (!secrets || secrets.length === 0) {
      throw new Error("At least one secret must be provided");
    }
    const authorized = await this.keyStorageService.authorizeKeyAccess(
      identifier,
      secrets
    );
    return this.keyBackends
      .forRow(authorized.row.backend)
      .toKeyPair(authorized, publicIdentifier);
  }

  /**
   * Delete a key pair from the key storage service when owernship can be proven
   * @param identifier 
   * @param secrets 
   * @returns 
   */
  async deleteKey(identifier: string, secrets: string[]): Promise<void> {
    const authorized = await this.keyStorageService.authorizeKeyAccess(
      identifier,
      secrets
    );
    await this.keyBackends
      .forRow(authorized.row.backend)
      .deleteRemote(authorized.row, identifier);
    return await this.keyStorageService.deleteKey(identifier, secrets);
  }

  /**
   * Hand out key attestation for an authorized caller.
   * Software keys are signed locally. Azure Managed HSM keys use the cached
   * row unless `refresh` is true, then `getKeyAttestation` on the HSM.
   */
  async getKeyAttestation(
    identifier: string,
    secrets: string[],
    refresh = false
  ): Promise<KeyAttestationResponse> {
    this.assertSecrets(secrets);
    const authorized = await this.keyStorageService.authorizeKeyAccess(
      identifier,
      secrets
    );
    const { row } = authorized;

    if (row.backend === KeyBackendId.SOFTWARE) {
      if (!loadKeyCustodyConfig().softwareKeyAttestationEnabled) {
        throw new UnsupportedException(
          "Software key attestation is disabled. Set SOFTWARE_KEY_ATTESTATION_ENABLED=true."
        );
      }
    }

    const backend = this.keyBackends.resolve(row.backend);

    if (!refresh && row.attestation) {
      return this.attestationFromCache(row.backend, identifier, row);
    }

    backend.assertAvailable();
    const issuedAt = new Date();
    const evidence = await backend.fetchAttestation(
      row,
      authorized,
      identifier,
      issuedAt
    );
    await this.keyStorageService.updateAttestation(
      identifier,
      JSON.stringify(evidence),
      issuedAt
    );

    return {
      backend: row.backend,
      identifier,
      azureKeyId: row.azureKeyId,
      azureKeyName: row.azureKeyName,
      googleKeyId: row.googleKeyId,
      googleKeyName: row.googleKeyName,
      attestation: evidence,
      attestationFetchedAt: issuedAt.toISOString(),
      refreshed: true,
    };
  }

  private attestationFromCache(
    backend: KeyBackendId,
    identifier: string,
    row: {
      azureKeyId: string | null;
      azureKeyName: string | null;
      googleKeyId?: string | null;
      googleKeyName?: string | null;
      attestation: string | null;
      attestationFetchedAt: Date | null;
    }
  ): KeyAttestationResponse {
    if (!row.attestation) {
      throw new KeyException("Stored key attestation is missing");
    }
    return {
      backend,
      identifier,
      azureKeyId: row.azureKeyId,
      azureKeyName: row.azureKeyName,
      googleKeyId: row.googleKeyId ?? null,
      googleKeyName: row.googleKeyName ?? null,
      attestation: parseStoredAttestation(row.attestation),
      attestationFetchedAt: row.attestationFetchedAt?.toISOString() ?? null,
      refreshed: false,
    };
  }

  /**
   * Decrypt a stored key with `secrets` and return it as a passphrase-encrypted
   * compact JWE. The original key stays in storage.
   */
  async exportKey(
    identifier: string,
    secrets: string[],
    passphrase: string
  ): Promise<string> {
    this.assertSecrets(secrets);
    const authorized = await this.keyStorageService.authorizeKeyAccess(
      identifier,
      secrets
    );
    if (this.keyStorageService.isHsmBackend(authorized.row.backend)) {
      throw new UnsupportedException(
        "HSM-backed keys cannot be exported"
      );
    }
    if (!loadKeyCustodyConfig().keyExportEnabled) {
      throw new UnsupportedException(
        "Key export is disabled while software key attestation is enabled"
      );
    }
    const storedKey = await this.keyStorageService.retrieveKey(
      identifier,
      secrets
    );
    this.assertMultibaseKey(storedKey);
    return await this.keyExportService.encrypt(
      {
        version: KEY_EXPORT_VERSION,
        id: identifier,
        signatureType: storedKey.signatureType,
        keyType: storedKey.keyType,
        publicKey: storedKey.publicKey,
        privateKey: storedKey.privateKey,
      },
      passphrase
    );
  }

  /**
   * Decrypt a passphrase-encrypted export and store it under `secrets`.
   * `identifier` overrides the id carried inside the export.
   * The verification method is built from the stored row. `signatureType` and
   * `keyType` are the values stored with that row.
   */
  async importKey(
    exportedKey: string,
    passphrase: string,
    secrets: string[],
    identifier?: string
  ): Promise<KeyResponse> {
    this.assertSecrets(secrets);
    const document = await this.keyExportService.decrypt(
      exportedKey,
      passphrase
    );
    const id = identifier ?? document.id;
    await this.keyStorageService.storeKey(
      id,
      document.signatureType,
      document.keyType,
      document.privateKey,
      document.publicKey,
      secrets
    );
    const storedKey = await this.keyStorageService.retrieveKey(id, secrets);
    this.assertMultibaseKey(storedKey);
    return {
      verificationMethod: await this.toVerificationMethod(
        storedKey.id,
        storedKey.signatureType,
        storedKey.keyType,
        storedKey.publicKey,
        storedKey.privateKey
      ),
      signatureType: storedKey.signatureType,
      keyType: storedKey.keyType,
    };
  }

  private assertSecrets(secrets: string[]): void {
    if (!secrets || secrets.length === 0) {
      throw new Error("At least one secret must be provided");
    }
  }

  private assertMultibaseKey<
    T extends { publicKey: unknown; privateKey: unknown; signatureType: SignatureType }
  >(
    storedKey: T
  ): asserts storedKey is T & { publicKey: string; privateKey: string } {
    if (
      typeof storedKey.publicKey !== "string" ||
      typeof storedKey.privateKey !== "string"
    ) {
      throw new UnsupportedException(
        `Unsupported key material for signature type ${storedKey.signatureType}`
      );
    }
  }

  /**
   * Public verification method for a stored multibase key.
   * Generate returns this shape. Import wraps it with the stored
   * `signatureType` and `keyType`. `JsonWebKey` is converted from the
   * multibase material; `Multikey` copies the public multibase.
   */
  private async toVerificationMethod(
    id: string,
    signatureType: SignatureType,
    keyFormat: KeyType,
    publicKeyMultibase: string,
    secretKeyMultibase: string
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
    const multikey = {
      type: "Multikey",
      id,
      controller,
      publicKeyMultibase,
      secretKeyMultibase,
    };
    if (signatureType === SignatureType.ED25519_2020) {
      const keyPair = await Ed25519Multikey.from(multikey);
      return {
        id,
        type: keyFormat,
        controller,
        publicKeyJwk: (await Ed25519Multikey.toJwk({
          keyPair,
          secretKey: false,
        })) as ECJsonWebKey,
      };
    }
    if (signatureType === SignatureType.ES256) {
      const keyPair = await EcdsaMultikey.from(multikey);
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
      const keyPair = (await RsaMultikey.from(multikey)) as any;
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
      `Unsupported signature type ${signatureType}`
    );
  }
}

function parseStoredAttestation(
  attestation: string
): KeyAttestationEvidence {
  try {
    return JSON.parse(attestation) as KeyAttestationEvidence;
  } catch {
    throw new KeyException("Stored key attestation is not valid JSON");
  }
}

import { Injectable, Optional } from "@nestjs/common";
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
import {
  AuthorizedKeyMaterial,
  KeyStorageService,
} from "./key-storage.service";
import { KeyExportService, KEY_EXPORT_VERSION } from "./key-export.service";
import { SoftwareKeyAttestationService } from "./software-key-attestation";
import { KeyType } from "../types";
import { KeyBackendId } from "../types/key-backend.enum";
import {
  ConfigurationException,
  KeyException,
  UnsupportedException,
} from "../types/custom-exceptions";
import {
  AzureManagedHsmAttestationEvidence,
  AzureManagedHsmService,
} from "../azure-managed-hsm";

@Injectable()
export class KeyService {
  constructor(
    private readonly keyStorageService: KeyStorageService,
    private readonly keyExportService: KeyExportService,
    private readonly softwareKeyAttestation: SoftwareKeyAttestationService,
    @Optional()
    private readonly azureManagedHsmService?: AzureManagedHsmService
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
    if (keyType === SignatureType.ED25519_2020) {
      return await this.generateEd25519Multikey(
        identifier,
        keyFormat,
        secrets
      );
    }
    if (keyType === SignatureType.ES256) {
      return await this.generateEcdsaMultikey(
        identifier,
        keyFormat,
        secrets
      );
    }
    if (keyType === SignatureType.PS256) {
      return await this.generateRsaMultikey(
        identifier,
        keyFormat,
        secrets
      );
    }
    throw new UnsupportedException(`Unsupported key type: ${keyType}`);
  }

  async getKeyPair(
    identifier: string,
    secrets: string[],
    publicIdentifier: string = identifier
  ): Promise<KeyPair> {
    if (!secrets || secrets.length === 0) {
      throw new Error("At least one secret must be provided");
    }
    const storedKey = await this.keyStorageService.retrieveKey(
      identifier,
      secrets,
      publicIdentifier
    );
    if (
      storedKey.signatureType === SignatureType.ED25519_2020
    ) {
      const ed25519Key = await Ed25519Multikey.from({
        type: 'Multikey',
        id: storedKey.id,
        controller: storedKey.controller,
        publicKeyMultibase: storedKey.publicKey,
        secretKeyMultibase: storedKey.privateKey,
      });

      return {...storedKey, signer: ed25519Key.signer, verifier: ed25519Key.verifier};
    }
    if (
      storedKey.signatureType === SignatureType.ES256
    ) {
      const ecdsaKey = await EcdsaMultikey.from({
        type: 'Multikey',
        id: storedKey.id,
        controller: storedKey.controller,
        publicKeyMultibase: storedKey.publicKey,
        secretKeyMultibase: storedKey.privateKey,
      });

      return {...storedKey, signer: ecdsaKey.signer, verifier: ecdsaKey.verifier};
    }
    if (
      storedKey.signatureType === SignatureType.PS256
    ) {
      const rsaKey = await RsaMultikey.from({
        type: 'Multikey',
        id: storedKey.id,
        controller: storedKey.controller,
        publicKeyMultibase: storedKey.publicKey,
        secretKeyMultibase: storedKey.privateKey,
      }) as any;

      return {...storedKey, signer: rsaKey.signer, verifier: rsaKey.verifier};
    }
    throw new UnsupportedException(
      `Unsupported signature type ${storedKey.signatureType} for key type ${storedKey.keyType}`
    );
  }

  async generateEd25519Multikey(
    identifier: string,
    keyFormat: KeyType,
    secrets: string[]
  ): Promise<VerificationMethod> {
    const keyPair = await Ed25519Multikey.generate({
      controller: identifier.split("#")[0],
      id: identifier,
    });
    if (!keyPair.id.split("#")[1]) {
      keyPair.id = `${identifier}#${keyPair.publicKeyMultibase}`;
    }
    await this.keyStorageService.storeKey(
      keyPair.id,
      SignatureType.ED25519_2020,
      keyFormat,
      keyPair.secretKeyMultibase,
      keyPair.publicKeyMultibase,
      secrets
    );
    return await this.toVerificationMethod(
      keyPair.id,
      SignatureType.ED25519_2020,
      keyFormat,
      keyPair.publicKeyMultibase,
      keyPair.secretKeyMultibase
    );
  }

  async generateEcdsaMultikey(
    identifier: string,
    keyFormat: KeyType,
    secrets: string[]
  ): Promise<VerificationMethod> {
    const keyPair = await EcdsaMultikey.generate({
      curve: 'P-256',
      controller: identifier.split("#")[0],
      id: identifier,
    });
    if (!keyPair.id.split("#")[1]) {
      keyPair.id = `${identifier}#${keyPair.publicKeyMultibase}`;
    }
    await this.keyStorageService.storeKey(
      keyPair.id,
      SignatureType.ES256,
      keyFormat,
      keyPair.secretKeyMultibase,
      keyPair.publicKeyMultibase,
      secrets
    );
    return await this.toVerificationMethod(
      keyPair.id,
      SignatureType.ES256,
      keyFormat,
      keyPair.publicKeyMultibase,
      keyPair.secretKeyMultibase
    );
  }

  async generateRsaMultikey(
    identifier: string,
    keyFormat: KeyType,
    secrets: string[]
  ): Promise<VerificationMethod> {
    const keyPair = await RsaMultikey.generate({
      controller: identifier.split("#")[0],
      id: identifier,
    }) as any;
    if (!keyPair.id.split("#")[1]) {
      keyPair.id = `${identifier}#${keyPair.publicKeyMultibase}`;
    }
    await this.keyStorageService.storeKey(
      keyPair.id,
      SignatureType.PS256,
      keyFormat,
      keyPair.secretKeyMultibase,
      keyPair.publicKeyMultibase,
      secrets
    );
    return await this.toVerificationMethod(
      keyPair.id,
      SignatureType.PS256,
      keyFormat,
      keyPair.publicKeyMultibase,
      keyPair.secretKeyMultibase
    );
  }

  /**
   * Delete a key pair from the key storage service when owernship can be proven
   * @param identifier 
   * @param secrets 
   * @returns 
   */
  async deleteKey(identifier: string, secrets: string[]): Promise<void> {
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
      return this.issueSoftwareKeyAttestation(identifier, authorized, refresh);
    }

    if (row.backend !== KeyBackendId.AZURE_MANAGED_HSM) {
      throw new UnsupportedException(
        `Key attestation is not available for backend ${row.backend}`
      );
    }

    if (!row.azureKeyName) {
      throw new KeyException(
        `HSM key for identifier ${identifier} is missing azureKeyName`
      );
    }

    if (!refresh && row.attestation) {
      return this.attestationFromCache(
        KeyBackendId.AZURE_MANAGED_HSM,
        identifier,
        row
      );
    }

    const azure = this.requireAzureManagedHsm();
    const version = versionFromAzureKeyId(row.azureKeyId);
    const evidence = await azure.getKeyAttestation(row.azureKeyName, version);
    const fetchedAt = new Date();
    await this.keyStorageService.updateAttestation(
      identifier,
      JSON.stringify(evidence),
      fetchedAt
    );

    return {
      backend: KeyBackendId.AZURE_MANAGED_HSM,
      identifier,
      azureKeyId: row.azureKeyId,
      azureKeyName: row.azureKeyName,
      attestation: evidence,
      attestationFetchedAt: fetchedAt.toISOString(),
      refreshed: true,
    };
  }

  private async issueSoftwareKeyAttestation(
    identifier: string,
    authorized: AuthorizedKeyMaterial,
    refresh: boolean
  ): Promise<KeyAttestationResponse> {
    const { row, publicKey } = authorized;
    if (!refresh && row.attestation) {
      return this.attestationFromCache(
        KeyBackendId.SOFTWARE,
        identifier,
        row
      );
    }
    if (typeof publicKey !== "string" || publicKey.length === 0) {
      throw new KeyException(
        `Software key for identifier ${identifier} has no public key`
      );
    }
    const issuedAt = new Date();
    const evidence = await this.softwareKeyAttestation.attest({
      kid: identifier,
      signatureType: row.signatureType,
      publicKeyMultibase: publicKey,
      created: row.createdAt,
      version: row.id,
      issuedAt,
    });
    await this.keyStorageService.updateAttestation(
      identifier,
      JSON.stringify(evidence),
      issuedAt
    );
    return {
      backend: KeyBackendId.SOFTWARE,
      identifier,
      azureKeyId: null,
      azureKeyName: null,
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

  private requireAzureManagedHsm(): AzureManagedHsmService {
    if (!this.azureManagedHsmService?.isEnabled()) {
      throw new ConfigurationException(
        "Azure Managed HSM is not enabled. Set AZURE_MANAGED_HSM_ENABLED=true " +
          "and AZURE_MANAGED_HSM_URL to retrieve key attestation."
      );
    }
    return this.azureManagedHsmService;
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

function versionFromAzureKeyId(azureKeyId: string | null): string | undefined {
  if (!azureKeyId) {
    return undefined;
  }
  const parts = azureKeyId.split("/").filter(Boolean);
  // …/keys/{name}/{version}
  if (parts.length < 2 || parts[parts.length - 2] === "keys") {
    return undefined;
  }
  return parts[parts.length - 1];
}

function parseStoredAttestation(
  attestation: string
): AzureManagedHsmAttestationEvidence {
  try {
    return JSON.parse(attestation) as AzureManagedHsmAttestationEvidence;
  } catch {
    throw new KeyException("Stored key attestation is not valid JSON");
  }
}

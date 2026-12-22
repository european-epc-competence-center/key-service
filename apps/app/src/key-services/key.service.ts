import { Injectable } from "@nestjs/common";
import { SignatureType } from "../types/key-types.enum";
import { KeyPair } from "../types/keypair.types";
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
import { verificationMethodFromMultibase } from "./verification-method";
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
    signatureType: SignatureType,
    keyType: KeyType,
    identifier: string,
    secrets: string[]
  ): Promise<VerificationMethod> {
    this.assertSecrets(secrets);
    const backend = this.keyBackends.forGenerate();
    if (!backend.supports(signatureType)) {
      if (
        backend.id !== KeyBackendId.SOFTWARE &&
        signatureType === SignatureType.ED25519_2020
      ) {
        throw new UnsupportedException(
          "HSM backends support ES256 and PS256 only; use the software backend for Ed25519"
        );
      }
      throw new UnsupportedException(`Unsupported key type: ${signatureType}`);
    }

    const created = await backend.generate(signatureType, identifier);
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
        signatureType,
        keyType,
        created.privateKeyMultibase,
        created.publicKeyMultibase,
        secrets
      );
      return verificationMethodFromMultibase(
        storedId,
        signatureType,
        keyType,
        created.publicKeyMultibase
      );
    }

    await this.keyStorageService.storeHsmKey({
      identifier: storedId,
      signatureType,
      keyType,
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
      signatureType,
      keyType,
      created.publicKeyMultibase
    );
  }

  async getKeyPair(
    identifier: string,
    secrets: string[],
    publicIdentifier: string = identifier
  ): Promise<KeyPair> {
    this.assertSecrets(secrets);
    const authorized = await this.keyStorageService.authorizeKeyAccess(
      identifier,
      secrets
    );
    return this.keyBackends
      .forRow(authorized.row.backend)
      .toKeyPair(authorized, publicIdentifier);
  }

  /**
   * Delete a key pair from storage when ownership can be proven.
   */
  async deleteKey(identifier: string, secrets: string[]): Promise<void> {
    this.assertSecrets(secrets);
    const authorized = await this.keyStorageService.authorizeKeyAccess(
      identifier,
      secrets
    );
    await this.keyBackends
      .forRow(authorized.row.backend)
      .deleteRemote(authorized.row, identifier);
    await this.keyStorageService.removeStoredKey(identifier);
  }

  /**
   * Hand out key attestation for an authorized caller.
   * Software keys are signed locally. HSM keys use the cached row unless
   * `refresh` is true, then the backend fetches live attestation.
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

    return attestationResponse({
      backend: row.backend,
      identifier,
      row,
      attestation: evidence,
      attestationFetchedAt: issuedAt.toISOString(),
      refreshed: true,
    });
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
    return attestationResponse({
      backend,
      identifier,
      row,
      attestation: parseStoredAttestation(row.attestation),
      attestationFetchedAt: row.attestationFetchedAt?.toISOString() ?? null,
      refreshed: false,
    });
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
    const storedKey = {
      signatureType: authorized.row.signatureType as SignatureType,
      keyType: authorized.row.keyType as KeyType,
      publicKey: authorized.publicKey,
      privateKey: authorized.privateKey,
    };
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
      verificationMethod: await verificationMethodFromMultibase(
        storedKey.id,
        storedKey.signatureType,
        storedKey.keyType,
        storedKey.publicKey
      ),
      signatureType: storedKey.signatureType,
      keyType: storedKey.keyType,
    };
  }

  private assertSecrets(secrets: string[]): void {
    if (!secrets || secrets.length === 0) {
      throw new KeyException("At least one secret must be provided");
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

}

function attestationResponse(input: {
  backend: KeyBackendId;
  identifier: string;
  row: {
    azureKeyId: string | null;
    azureKeyName: string | null;
    googleKeyId?: string | null;
    googleKeyName?: string | null;
  };
  attestation: KeyAttestationEvidence;
  attestationFetchedAt: string | null;
  refreshed: boolean;
}): KeyAttestationResponse {
  return {
    backend: input.backend,
    identifier: input.identifier,
    azureKeyId: input.row.azureKeyId,
    azureKeyName: input.row.azureKeyName,
    googleKeyId: input.row.googleKeyId ?? null,
    googleKeyName: input.row.googleKeyName ?? null,
    attestation: input.attestation,
    attestationFetchedAt: input.attestationFetchedAt,
    refreshed: input.refreshed,
  };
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

import {
  GeneratedKeyMaterial,
  KeyBackend,
} from "./key-backend";
import { KeyAttestationEvidence } from "./key-backend.types";
import { hsmKeyPairFromAuthorized, hsmSupports } from "./hsm-key-pair";
import {
  hsmSignAlgorithm,
  requireHsmSignatureType,
} from "./hsm-crypto";
import { publicJwkToMultibase } from "../key-services/hsm-public-key";
import { EncryptedKey } from "../key-services/entities/encrypted-key.entity";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import { KeyPair } from "../types/keypair.types";
import { SignatureType } from "../types/key-types.enum";
import { HsmPublicJwk } from "../key-services/hsm-public-key";
import { HsmSignAlgorithm } from "./hsm-crypto";

export interface HsmCreatedKey {
  keyId: string;
  name: string;
  publicJwk: HsmPublicJwk;
}

export interface HsmBackendOps {
  id: KeyBackendId;
  vendorLabel: string;
  isEnabled(): boolean;
  throwUnavailable(): never;
  toKeyName(identifier: string): string;
  createSigningKey(
    name: string,
    algorithm: HsmSignAlgorithm
  ): Promise<HsmCreatedKey>;
  signMessage(
    keyId: string,
    algorithm: HsmSignAlgorithm,
    bytes: Uint8Array
  ): Promise<Uint8Array>;
  deleteRemote(row: EncryptedKey): Promise<void>;
  fetchAttestation(row: EncryptedKey): Promise<KeyAttestationEvidence>;
  keyIdFromRow(row: EncryptedKey): string | null;
  keyNameFromRow(row: EncryptedKey): string | null;
  storedIds(created: HsmCreatedKey): Partial<GeneratedKeyMaterial>;
}

/** Shared generate / unlock / delete / attest flow for HSM custody backends. */
export class HsmKeyBackend implements KeyBackend {
  readonly id: KeyBackendId;

  constructor(private readonly ops: HsmBackendOps) {
    this.id = ops.id;
  }

  supports(signatureType: SignatureType): boolean {
    return hsmSupports(signatureType);
  }

  isAvailable(): boolean {
    return this.ops.isEnabled();
  }

  assertAvailable(): void {
    if (!this.isAvailable()) {
      this.ops.throwUnavailable();
    }
  }

  async generate(
    signatureType: SignatureType,
    identifier: string
  ): Promise<GeneratedKeyMaterial> {
    this.assertAvailable();
    requireHsmSignatureType(signatureType);
    const name = this.ops.toKeyName(identifier);
    const created = await this.ops.createSigningKey(
      name,
      hsmSignAlgorithm(signatureType)
    );
    return {
      publicKeyMultibase: await publicJwkToMultibase(
        signatureType,
        created.publicJwk
      ),
      azureKeyId: null,
      azureKeyName: null,
      googleKeyId: null,
      googleKeyName: null,
      ...this.ops.storedIds(created),
    };
  }

  toKeyPair(
    authorized: AuthorizedKeyMaterial,
    publicIdentifier: string
  ): Promise<KeyPair> {
    this.assertAvailable();
    return hsmKeyPairFromAuthorized(
      authorized,
      publicIdentifier,
      async (algorithm, bytes) => {
        const keyId = this.ops.keyIdFromRow(authorized.row);
        if (!keyId) {
          throw new KeyException(
            `${this.ops.vendorLabel} key is missing ${this.keyIdField()}`
          );
        }
        return this.ops.signMessage(keyId, algorithm, bytes);
      }
    );
  }

  async deleteRemote(row: EncryptedKey, identifier: string): Promise<void> {
    this.assertAvailable();
    this.requireKeyName(row, identifier);
    await this.ops.deleteRemote(row);
  }

  async fetchAttestation(
    row: EncryptedKey,
    _authorized: AuthorizedKeyMaterial,
    identifier: string,
    _issuedAt: Date
  ): Promise<KeyAttestationEvidence> {
    this.assertAvailable();
    this.requireKeyName(row, identifier);
    return this.ops.fetchAttestation(row);
  }

  private requireKeyName(row: EncryptedKey, identifier: string): void {
    if (!this.ops.keyNameFromRow(row)) {
      throw new KeyException(
        `HSM key for identifier ${identifier} is missing ${this.keyNameField()}`
      );
    }
  }

  private keyIdField(): string {
    return this.ops.id === KeyBackendId.AZURE_MANAGED_HSM
      ? "azureKeyId"
      : "googleKeyId";
  }

  private keyNameField(): string {
    return this.ops.id === KeyBackendId.AZURE_MANAGED_HSM
      ? "azureKeyName"
      : "googleKeyName";
  }
}

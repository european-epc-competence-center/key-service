import { Injectable } from "@nestjs/common";
import {
  GeneratedKeyMaterial,
  KeyBackend,
} from "../key-backends/key-backend";
import { KeyAttestationEvidence } from "../key-backends/key-backend.types";
import {
  hsmKeyPairFromAuthorized,
  hsmSupports,
} from "../key-backends/hsm-key-pair";
import { throwAzureUnavailable } from "../key-backends/key-backend.errors";
import { publicJwkToMultibase } from "../key-services/hsm-public-key";
import { EncryptedKey } from "../key-services/entities/encrypted-key.entity";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyException, UnsupportedException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import { KeyPair } from "../types/keypair.types";
import { SignatureType } from "../types/key-types.enum";
import { AzureManagedHsmService } from "./azure-managed-hsm.service";

@Injectable()
export class AzureManagedHsmBackend implements KeyBackend {
  readonly id = KeyBackendId.AZURE_MANAGED_HSM;

  constructor(private readonly azure: AzureManagedHsmService) {}

  supports(signatureType: SignatureType): boolean {
    return hsmSupports(signatureType);
  }

  isAvailable(): boolean {
    return this.azure.isEnabled();
  }

  assertAvailable(): void {
    if (!this.isAvailable()) {
      throwAzureUnavailable();
    }
  }

  async generate(
    signatureType: SignatureType,
    identifier: string
  ): Promise<GeneratedKeyMaterial> {
    this.assertAvailable();
    if (
      signatureType !== SignatureType.ES256 &&
      signatureType !== SignatureType.PS256
    ) {
      throw new UnsupportedException(`Unsupported key type: ${signatureType}`);
    }
    const name = this.azure.toKeyName(identifier);
    const created = await this.azure.createSigningKey(
      name,
      signatureType === SignatureType.ES256 ? "ES256" : "PS256"
    );
    return {
      publicKeyMultibase: await publicJwkToMultibase(
        signatureType,
        created.publicJwk
      ),
      azureKeyId: created.keyId,
      azureKeyName: created.name,
      googleKeyId: null,
      googleKeyName: null,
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
        if (!authorized.row.azureKeyId) {
          throw new KeyException("Azure HSM key is missing azureKeyId");
        }
        return this.azure.signMessage(
          authorized.row.azureKeyId,
          algorithm,
          bytes
        );
      }
    );
  }

  async deleteRemote(row: EncryptedKey, identifier: string): Promise<void> {
    this.assertAvailable();
    if (!row.azureKeyName) {
      throw new KeyException(
        `HSM key for identifier ${identifier} is missing azureKeyName`
      );
    }
    await this.azure.deleteKey(row.azureKeyName);
  }

  async fetchAttestation(
    row: EncryptedKey,
    _authorized: AuthorizedKeyMaterial,
    identifier: string,
    _issuedAt: Date
  ): Promise<KeyAttestationEvidence> {
    this.assertAvailable();
    if (!row.azureKeyName) {
      throw new KeyException(
        `HSM key for identifier ${identifier} is missing azureKeyName`
      );
    }
    return this.azure.getKeyAttestation(
      row.azureKeyName,
      versionFromAzureKeyId(row.azureKeyId)
    );
  }
}

export function versionFromAzureKeyId(
  azureKeyId: string | null
): string | undefined {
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

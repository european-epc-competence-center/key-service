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
import { throwGoogleUnavailable } from "../key-backends/key-backend.errors";
import { publicJwkToMultibase } from "../key-services/hsm-public-key";
import { EncryptedKey } from "../key-services/entities/encrypted-key.entity";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyException, UnsupportedException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import { KeyPair } from "../types/keypair.types";
import { SignatureType } from "../types/key-types.enum";
import { versionFromGoogleKeyId } from "./google-cloud-hsm.mapper";
import { GoogleCloudHsmService } from "./google-cloud-hsm.service";

@Injectable()
export class GoogleCloudHsmBackend implements KeyBackend {
  readonly id = KeyBackendId.GOOGLE_CLOUD_HSM;

  constructor(private readonly google: GoogleCloudHsmService) {}

  supports(signatureType: SignatureType): boolean {
    return hsmSupports(signatureType);
  }

  isAvailable(): boolean {
    return this.google.isEnabled();
  }

  assertAvailable(): void {
    if (!this.isAvailable()) {
      throwGoogleUnavailable();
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
    const name = this.google.toKeyName(identifier);
    const created = await this.google.createSigningKey(
      name,
      signatureType === SignatureType.ES256 ? "ES256" : "PS256"
    );
    return {
      publicKeyMultibase: await publicJwkToMultibase(
        signatureType,
        created.publicJwk
      ),
      azureKeyId: null,
      azureKeyName: null,
      googleKeyId: created.keyId,
      googleKeyName: created.name,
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
        if (!authorized.row.googleKeyId) {
          throw new KeyException("Google HSM key is missing googleKeyId");
        }
        return this.google.signMessage(
          authorized.row.googleKeyId,
          algorithm,
          bytes
        );
      }
    );
  }

  async deleteRemote(row: EncryptedKey, identifier: string): Promise<void> {
    this.assertAvailable();
    if (!row.googleKeyName) {
      throw new KeyException(
        `HSM key for identifier ${identifier} is missing googleKeyName`
      );
    }
    await this.google.deleteKey(
      row.googleKeyName,
      versionFromGoogleKeyId(row.googleKeyId)
    );
  }

  async fetchAttestation(
    row: EncryptedKey,
    _authorized: AuthorizedKeyMaterial,
    identifier: string,
    _issuedAt: Date
  ): Promise<KeyAttestationEvidence> {
    this.assertAvailable();
    if (!row.googleKeyName) {
      throw new KeyException(
        `HSM key for identifier ${identifier} is missing googleKeyName`
      );
    }
    return this.google.getKeyAttestation(
      row.googleKeyName,
      versionFromGoogleKeyId(row.googleKeyId)
    );
  }
}

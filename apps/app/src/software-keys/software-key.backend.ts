import { Injectable } from "@nestjs/common";
import {
  GeneratedKeyMaterial,
  KeyBackend,
} from "../key-backends/key-backend";
import { KeyAttestationEvidence } from "../key-backends/key-backend.types";
import { EncryptedKey } from "../key-services/entities/encrypted-key.entity";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import { KeyPair } from "../types/keypair.types";
import { SignatureType } from "../types/key-types.enum";
import { SoftwareKeyAttestationService } from "./software-key-attestation";
import { SoftwareKeyService } from "./software-key.service";

@Injectable()
export class SoftwareKeyBackend implements KeyBackend {
  readonly id = KeyBackendId.SOFTWARE;

  constructor(
    private readonly softwareKeys: SoftwareKeyService,
    private readonly softwareKeyAttestation: SoftwareKeyAttestationService
  ) {}

  supports(signatureType: SignatureType): boolean {
    return this.softwareKeys.supports(signatureType);
  }

  isAvailable(): boolean {
    return true;
  }

  assertAvailable(): void {
    // Software custody is always available.
  }

  async generate(
    signatureType: SignatureType,
    identifier: string
  ): Promise<GeneratedKeyMaterial> {
    const created = await this.softwareKeys.generate(signatureType, identifier);
    return {
      publicKeyMultibase: created.publicKeyMultibase,
      privateKeyMultibase: created.privateKeyMultibase,
    };
  }

  toKeyPair(
    authorized: AuthorizedKeyMaterial,
    publicIdentifier: string
  ): Promise<KeyPair> {
    return this.softwareKeys.toKeyPair(authorized, publicIdentifier);
  }

  async deleteRemote(_row: EncryptedKey, _identifier: string): Promise<void> {
    // Software keys exist only as the encrypted database row.
  }

  async fetchAttestation(
    row: EncryptedKey,
    authorized: AuthorizedKeyMaterial,
    identifier: string,
    issuedAt: Date
  ): Promise<KeyAttestationEvidence> {
    const { publicKey } = authorized;
    if (typeof publicKey !== "string" || publicKey.length === 0) {
      throw new KeyException(
        `Software key for identifier ${identifier} has no public key`
      );
    }
    return this.softwareKeyAttestation.attest({
      kid: identifier,
      signatureType: row.signatureType,
      publicKeyMultibase: publicKey,
      created: row.createdAt,
      version: row.id,
      issuedAt,
    });
  }
}

import { EncryptedKey } from "../key-services/entities/encrypted-key.entity";
import { AuthorizedKeyMaterial } from "../key-services/key-storage.service";
import { KeyBackendId } from "../types/key-backend.enum";
import { KeyPair } from "../types/keypair.types";
import { SignatureType } from "../types/key-types.enum";
import { KeyAttestationEvidence } from "./key-backend.types";

/** Material produced by a backend generate call. Persistence stays in KeyService. */
export interface GeneratedKeyMaterial {
  publicKeyMultibase: string;
  /** Present only for software-backed keys. */
  privateKeyMultibase?: string;
  azureKeyId?: string | null;
  azureKeyName?: string | null;
  googleKeyId?: string | null;
  googleKeyName?: string | null;
}

/**
 * Custody backend for generate, unlock-for-sign, remote delete, and attestation.
 * Software, Azure Managed HSM, and Google Cloud HSM each implement this contract.
 */
export interface KeyBackend {
  readonly id: KeyBackendId;

  supports(signatureType: SignatureType): boolean;

  isAvailable(): boolean;

  /** Throw the current configuration error when this backend cannot be used. */
  assertAvailable(): void;

  generate(
    signatureType: SignatureType,
    identifier: string
  ): Promise<GeneratedKeyMaterial>;

  toKeyPair(
    authorized: AuthorizedKeyMaterial,
    publicIdentifier: string
  ): Promise<KeyPair>;

  /** Remote HSM delete. Software is a no-op; the DB row is removed by KeyService. */
  deleteRemote(row: EncryptedKey, identifier: string): Promise<void>;

  fetchAttestation(
    row: EncryptedKey,
    authorized: AuthorizedKeyMaterial,
    identifier: string,
    issuedAt: Date
  ): Promise<KeyAttestationEvidence>;
}

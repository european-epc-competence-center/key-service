import {
  Entity,
  PrimaryGeneratedColumn,
  Column,
  CreateDateColumn,
  Index,
  Unique,
} from "typeorm";
import { KeyBackendId } from "../../types/key-backend.enum";

@Entity("keys")
@Unique("UQ_keys_identifier_type_signature", [
  "identifier",
  "keyType",
  "signatureType",
])
@Index("IDX_keys_type_signature", ["keyType", "signatureType"])
export class EncryptedKey {
  @PrimaryGeneratedColumn("uuid")
  id!: string;

  @Column({ type: "varchar", length: 255 })
  @Index("IDX_keys_identifier")
  identifier!: string;

  @Column({ type: "varchar", length: 50 })
  keyType!: string;

  @Column({ type: "varchar", length: 50 })
  signatureType!: string;

  /**
   * Custody backend. Software rows encrypt a private key; Azure HSM rows store
   * a public key + authProof only (private material never leaves the HSM).
   */
  @Column({ type: "varchar", length: 50, default: KeyBackendId.SOFTWARE })
  @Index("IDX_keys_backend")
  backend!: KeyBackendId;

  /** Null for Azure Managed HSM keys (no exportable private material). */
  @Column({ type: "text", nullable: true })
  encryptedPrivateKey!: string | null;

  @Column({ type: "text" })
  encryptedPublicKey!: string;

  /** Full versioned Azure key URI (`https://…/keys/{name}/{version}`). */
  @Column({ type: "text", nullable: true })
  azureKeyId!: string | null;

  /** Azure key name used for delete / attestation. */
  @Column({ type: "varchar", length: 255, nullable: true })
  azureKeyName!: string | null;

  /**
   * Full Google Cloud KMS version resource name
   * (`projects/…/cryptoKeyVersions/{version}`). Prefer this for sign.
   */
  @Column({ type: "text", nullable: true })
  googleKeyId!: string | null;

  /** Google Cloud KMS cryptoKeyId used for delete / attestation. */
  @Column({ type: "varchar", length: 63, nullable: true })
  googleKeyName!: string | null;

  /**
   * Encrypted random capability proving knowledge of `secrets` for HSM rows
   * (there is no private ciphertext to decrypt).
   */
  @Column({ type: "text", nullable: true })
  authProof!: string | null;

  /** Cached key attestation JSON (Azure HSM evidence or software attestation). */
  @Column({ type: "text", nullable: true })
  attestation!: string | null;

  @Column({ type: "timestamp", nullable: true })
  attestationFetchedAt!: Date | null;

  @CreateDateColumn()
  @Index("IDX_keys_created_at")
  createdAt!: Date;
}

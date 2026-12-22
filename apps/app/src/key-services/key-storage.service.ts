import { randomBytes } from "crypto";
import { ConflictException, Injectable, NotFoundException } from "@nestjs/common";
import { InjectRepository } from "@nestjs/typeorm";
import { Repository } from "typeorm";
import { EncryptedKey } from "./entities/encrypted-key.entity";
import { SignatureType } from "../types/key-types.enum";
import { SecretService } from "./secret.service";
import { FailedAttemptsCacheService } from "./failed-attempts-cache.service";
import { KeyType, RawKeypair } from "../types";
import { KeyBackendId } from "../types/key-backend.enum";
import {
  KeyException,
  TooManyFailedAttemptsException,
} from "../types/custom-exceptions";
import { failedAttemptsCacheConfig } from "../config/failed-attempts.config";

export interface AuthorizedKeyMaterial {
  row: EncryptedKey;
  publicKey: string;
  /** Present only for software-backed keys. */
  privateKey?: string;
}

@Injectable()
export class KeyStorageService {
  constructor(
    @InjectRepository(EncryptedKey)
    private readonly encryptedKeyRepository: Repository<EncryptedKey>,
    private readonly secretService: SecretService,
    private readonly failedAttemptsCache: FailedAttemptsCacheService
  ) {}

  async storeKey(
    identifier: string,
    signatureType: SignatureType,
    keyType: KeyType,
    privateKey: unknown,
    publicKey: unknown,
    secrets: string[]
  ): Promise<EncryptedKey> {
    const encryptedPrivateKey = this.secretService.encrypt(
      JSON.stringify(privateKey),
      secrets
    );
    const encryptedPublicKey = this.secretService.encrypt(
      JSON.stringify(publicKey),
      secrets
    );
    const hashedIdentifier = this.secretService.hash(identifier);

    await this.assertIdentifierAvailable(hashedIdentifier, keyType, identifier);

    const encryptedKey = this.encryptedKeyRepository.create({
      identifier: hashedIdentifier,
      signatureType,
      keyType,
      backend: KeyBackendId.SOFTWARE,
      encryptedPrivateKey,
      encryptedPublicKey,
      azureKeyId: null,
      azureKeyName: null,
      googleKeyId: null,
      googleKeyName: null,
      authProof: null,
      attestation: null,
      attestationFetchedAt: null,
    });
    return await this.encryptedKeyRepository.save(encryptedKey);
  }

  /**
   * Persist an HSM-backed row. Private material stays in the HSM; `authProof`
   * is a random capability encrypted with the caller's secrets.
   */
  async storeHsmKey(input: {
    identifier: string;
    signatureType: SignatureType;
    keyType: KeyType;
    publicKey: unknown;
    secrets: string[];
    backend: KeyBackendId;
    azureKeyId?: string | null;
    azureKeyName?: string | null;
    googleKeyId?: string | null;
    googleKeyName?: string | null;
  }): Promise<EncryptedKey> {
    const encryptedPublicKey = this.secretService.encrypt(
      JSON.stringify(input.publicKey),
      input.secrets
    );
    const capability = this.secretService.encrypt(
      JSON.stringify({ nonce: randomCapability() }),
      input.secrets
    );
    const hashedIdentifier = this.secretService.hash(input.identifier);
    await this.assertIdentifierAvailable(
      hashedIdentifier,
      input.keyType,
      input.identifier
    );

    const encryptedKey = this.encryptedKeyRepository.create({
      identifier: hashedIdentifier,
      signatureType: input.signatureType,
      keyType: input.keyType,
      backend: input.backend,
      encryptedPrivateKey: null,
      encryptedPublicKey,
      azureKeyId: input.azureKeyId ?? null,
      azureKeyName: input.azureKeyName ?? null,
      googleKeyId: input.googleKeyId ?? null,
      googleKeyName: input.googleKeyName ?? null,
      authProof: capability,
      attestation: null,
      attestationFetchedAt: null,
    });
    return await this.encryptedKeyRepository.save(encryptedKey);
  }

  /**
   * Prove `secrets` authorize access to the row.
   * Software: decrypt private + public. HSM: decrypt authProof + public.
   */
  async authorizeKeyAccess(
    identifier: string,
    secrets: string[]
  ): Promise<AuthorizedKeyMaterial> {
    const hashedIdentifier = this.secretService.hash(identifier);

    if (this.failedAttemptsCache.isBlocked(hashedIdentifier)) {
      throw new TooManyFailedAttemptsException(
        `Too many failed decryption attempts for identifier: ${identifier}`,
        failedAttemptsCacheConfig.cooldownPeriodSeconds
      );
    }

    const row = await this.encryptedKeyRepository.findOne({
      where: { identifier: hashedIdentifier },
    });

    if (!row) {
      throw new NotFoundException(
        `Key with identifier ${identifier} not found`
      );
    }

    try {
      const publicKey = JSON.parse(
        this.secretService.decrypt(row.encryptedPublicKey, secrets)
      ) as string;

      if (isHsmBackend(row.backend)) {
        if (!row.authProof) {
          throw new KeyException(
            `HSM key for identifier ${identifier} is missing authProof`
          );
        }
        this.secretService.decrypt(row.authProof, secrets);
        return { row, publicKey };
      }

      if (!row.encryptedPrivateKey) {
        throw new KeyException(
          `Software key for identifier ${identifier} is missing private key material`
        );
      }
      const privateKey = JSON.parse(
        this.secretService.decrypt(row.encryptedPrivateKey, secrets)
      ) as string;
      return { row, publicKey, privateKey };
    } catch (error) {
      if (
        error instanceof TooManyFailedAttemptsException ||
        error instanceof KeyException ||
        error instanceof NotFoundException
      ) {
        throw error;
      }

      this.failedAttemptsCache.recordFailedAttempt(hashedIdentifier);

      if (this.failedAttemptsCache.isBlocked(hashedIdentifier)) {
        throw new TooManyFailedAttemptsException(
          `Too many failed decryption attempts for identifier: ${identifier}`,
          failedAttemptsCacheConfig.cooldownPeriodSeconds
        );
      }

      throw new KeyException(
        `Failed to decrypt key for identifier: ${identifier}`
      );
    }
  }

  async retrieveKey(
    identifier: string,
    secrets: string[],
    publicIdentifier: string = identifier
  ): Promise<RawKeypair> {
    const { row, publicKey, privateKey } = await this.authorizeKeyAccess(
      identifier,
      secrets
    );

    if (isHsmBackend(row.backend)) {
      throw new KeyException(
        `Key ${identifier} is HSM-backed; software retrieve is not supported`
      );
    }

    if (privateKey == null) {
      throw new KeyException(
        `Failed to decrypt key for identifier: ${identifier}`
      );
    }

    return {
      id: publicIdentifier,
      keyType: row.keyType as KeyType,
      signatureType: row.signatureType as SignatureType,
      controller: publicIdentifier.split("#")[0],
      privateKey,
      publicKey,
    };
  }

  async updateAttestation(
    identifier: string,
    attestation: string,
    fetchedAt: Date = new Date()
  ): Promise<EncryptedKey> {
    const hashedIdentifier = this.secretService.hash(identifier);
    const row = await this.encryptedKeyRepository.findOne({
      where: { identifier: hashedIdentifier },
    });
    if (!row) {
      throw new NotFoundException(
        `Key with identifier ${identifier} not found`
      );
    }
    row.attestation = attestation;
    row.attestationFetchedAt = fetchedAt;
    return await this.encryptedKeyRepository.save(row);
  }

  async deleteKey(identifier: string, secrets: string[]): Promise<void> {
    await this.authorizeKeyAccess(identifier, secrets);
    await this.removeStoredKey(identifier);
  }

  /** Delete a row after the caller has already authorized access. */
  async removeStoredKey(identifier: string): Promise<void> {
    const hashedIdentifier = this.secretService.hash(identifier);
    await this.encryptedKeyRepository.delete({ identifier: hashedIdentifier });
  }

  isHsmBackend(backend: KeyBackendId): boolean {
    return isHsmBackend(backend);
  }

  private async assertIdentifierAvailable(
    hashedIdentifier: string,
    keyType: KeyType | string,
    identifier: string
  ): Promise<void> {
    const existingKey = await this.encryptedKeyRepository.findOne({
      where: { identifier: hashedIdentifier, keyType },
    });
    if (existingKey) {
      throw new ConflictException(
        `Key with identifier ${identifier} already exists`
      );
    }
  }
}

function isHsmBackend(backend: KeyBackendId): boolean {
  return (
    backend === KeyBackendId.AZURE_MANAGED_HSM ||
    backend === KeyBackendId.GOOGLE_CLOUD_HSM
  );
}

function randomCapability(): string {
  return randomBytes(32).toString("base64url");
}

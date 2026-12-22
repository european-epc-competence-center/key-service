import { Inject, Injectable, Optional } from "@nestjs/common";
import { createHash } from "crypto";
import type { TokenCredential } from "@azure/identity";
import type { KeyClient } from "@azure/keyvault-keys";
import {
  ConfigurationException,
  KeyException,
} from "../types/custom-exceptions";
import {
  AZURE_HSM_CURVE_P256,
  AZURE_HSM_KEY_TYPE_EC,
  AZURE_HSM_KEY_TYPE_RSA,
  AZURE_HSM_SIGN_VERIFY_OPS,
  AZURE_MANAGED_HSM_CONFIG,
  AZURE_MANAGED_HSM_CREDENTIAL,
  AZURE_MANAGED_HSM_CRYPTO_FACTORY,
  AZURE_MANAGED_HSM_KEY_CLIENT,
  AzureManagedHsmCryptoFactory,
} from "./azure-managed-hsm.constants";
import {
  azureKeyToPublicJwk,
  inferSignAlgorithm,
  serializeKeyAttestation,
} from "./azure-managed-hsm.mapper";
import {
  loadAzureIdentity,
  loadAzureKeyVaultKeys,
} from "./azure-managed-hsm.sdk";
import {
  AzureManagedHsmAttestationEvidence,
  AzureManagedHsmConfig,
  AzureManagedHsmCreatedKey,
  AzureManagedHsmSignAlgorithm,
} from "./azure-managed-hsm.types";

const SHA256_DIGEST_BYTES = 32;

/**
 * Dedicated Azure Key Vault Managed HSM client.
 *
 * Disabled by default. When enabled, private key material never leaves the HSM.
 * Auth: AKS workload identity / managed identity, or local `az login` /
 * `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` + `AZURE_CLIENT_SECRET`.
 *
 * Azure SDK packages are imported only when an enabled call must construct a
 * real credential or client. Test doubles skip that load.
 */
@Injectable()
export class AzureManagedHsmService {
  private credential?: TokenCredential;
  private keyClient?: KeyClient;
  private readonly cryptoFactory?: AzureManagedHsmCryptoFactory;

  constructor(
    @Inject(AZURE_MANAGED_HSM_CONFIG)
    private readonly config: AzureManagedHsmConfig,
    @Optional()
    @Inject(AZURE_MANAGED_HSM_CREDENTIAL)
    credential?: TokenCredential,
    @Optional()
    @Inject(AZURE_MANAGED_HSM_KEY_CLIENT)
    keyClient?: KeyClient,
    @Optional()
    @Inject(AZURE_MANAGED_HSM_CRYPTO_FACTORY)
    cryptoFactory?: AzureManagedHsmCryptoFactory
  ) {
    this.credential = credential;
    this.keyClient = keyClient;
    this.cryptoFactory = cryptoFactory;
  }

  isEnabled(): boolean {
    return this.config.enabled;
  }

  getConfig(): Readonly<AzureManagedHsmConfig> {
    return this.config;
  }

  /**
   * Map a wallet/key-service identifier to a stable Azure key name
   * (alphanumeric + `-` only).
   */
  toKeyName(identifier: string): string {
    const hash = createHash("sha256")
      .update(identifier)
      .digest("hex")
      .slice(0, 32);
    return `${this.config.keyPrefix}${hash}`;
  }

  /**
   * Create a non-exportable signing key in Managed HSM.
   * - ES256 → EC-HSM P-256
   * - PS256 → RSA-HSM 4096
   */
  async createSigningKey(
    name: string,
    algorithm: AzureManagedHsmSignAlgorithm
  ): Promise<AzureManagedHsmCreatedKey> {
    const client = await this.requireKeyClient();

    const key =
      algorithm === "ES256"
        ? await client.createKey(name, AZURE_HSM_KEY_TYPE_EC, {
            curve: AZURE_HSM_CURVE_P256,
            keyOps: [...AZURE_HSM_SIGN_VERIFY_OPS],
          })
        : await client.createKey(name, AZURE_HSM_KEY_TYPE_RSA, {
            keySize: 4096,
            keyOps: [...AZURE_HSM_SIGN_VERIFY_OPS],
          });

    if (!key.id) {
      throw new KeyException("Azure createKey did not return a key id");
    }

    return {
      keyId: key.id,
      name,
      version: key.properties.version,
      algorithm,
      publicJwk: azureKeyToPublicJwk(key),
    };
  }

  /**
   * Sign a pre-computed digest. Managed HSM does **not** hash the message;
   * callers must SHA-256 (ES256/PS256) locally, then pass the 32-byte digest.
   */
  async signDigest(
    keyId: string,
    algorithm: AzureManagedHsmSignAlgorithm,
    digest: Uint8Array | Buffer
  ): Promise<Uint8Array> {
    this.assertEnabled();
    if (digest.length !== SHA256_DIGEST_BYTES) {
      throw new KeyException(
        `Azure ${algorithm} expects a ${SHA256_DIGEST_BYTES}-byte SHA-256 digest, got ${digest.length} bytes`
      );
    }
    const crypto = await this.requireCryptoClient(keyId);
    const { result } = await crypto.sign(algorithm, digest);
    if (!result) {
      throw new KeyException("Azure sign returned an empty signature");
    }
    return result;
  }

  /**
   * Hash message bytes with SHA-256 and sign the digest (convenience for
   * JWT / Data Integrity paths that receive raw signing input).
   */
  async signMessage(
    keyId: string,
    algorithm: AzureManagedHsmSignAlgorithm,
    message: Uint8Array | Buffer | string
  ): Promise<Uint8Array> {
    const bytes =
      typeof message === "string" ? new TextEncoder().encode(message) : message;
    const digest = createHash("sha256").update(bytes).digest();
    return this.signDigest(keyId, algorithm, digest);
  }

  async getPublicKey(
    name: string,
    version?: string
  ): Promise<AzureManagedHsmCreatedKey> {
    const client = await this.requireKeyClient();
    const key = await client.getKey(name, { version });
    if (!key.id) {
      throw new KeyException(`Azure getKey(${name}) returned no key id`);
    }
    return {
      keyId: key.id,
      name,
      version: key.properties.version,
      algorithm: inferSignAlgorithm(key),
      publicJwk: azureKeyToPublicJwk(key),
    };
  }

  /**
   * Soft-delete a key (polls until deleted). Purge is a separate ops concern
   * governed by the Managed HSM retention policy.
   */
  async deleteKey(name: string): Promise<void> {
    const client = await this.requireKeyClient();
    const poller = await client.beginDeleteKey(name);
    await poller.pollUntilDone();
  }

  /**
   * Fetch Managed HSM key attestation (public key + attestation blobs +
   * certificate chain material) for provider SKA / custody evidence.
   * Requires `@azure/keyvault-keys` ≥ 4.10.
   */
  async getKeyAttestation(
    name: string,
    version?: string
  ): Promise<AzureManagedHsmAttestationEvidence> {
    const client = await this.requireKeyClient();
    const key = await client.getKeyAttestation(
      name,
      version ? { version } : undefined
    );
    return serializeKeyAttestation(key);
  }

  private async requireKeyClient(): Promise<KeyClient> {
    this.assertEnabled();
    if (!this.keyClient) {
      const { KeyClient } = await loadAzureKeyVaultKeys();
      this.keyClient = new KeyClient(
        this.config.url,
        await this.requireCredential()
      );
    }
    return this.keyClient;
  }

  private async requireCredential(): Promise<TokenCredential> {
    this.assertEnabled();
    if (!this.credential) {
      const { DefaultAzureCredential } = await loadAzureIdentity();
      this.credential = new DefaultAzureCredential();
    }
    return this.credential;
  }

  private async requireCryptoClient(keyId: string) {
    const credential = await this.requireCredential();
    if (this.cryptoFactory) {
      return this.cryptoFactory(keyId, credential);
    }
    const { CryptographyClient } = await loadAzureKeyVaultKeys();
    return new CryptographyClient(keyId, credential);
  }

  private assertEnabled(): void {
    if (!this.config.enabled) {
      throw new ConfigurationException(
        "Azure Managed HSM is disabled. Set AZURE_MANAGED_HSM_ENABLED=true " +
          "and AZURE_MANAGED_HSM_URL to enable device custody."
      );
    }
  }
}

import { Inject, Injectable, Optional } from "@nestjs/common";
import { createHash } from "crypto";
import {
  ConfigurationException,
  KeyException,
} from "../types/custom-exceptions";
import {
  GOOGLE_CLOUD_HSM_ALGORITHMS,
  GOOGLE_CLOUD_HSM_CONFIG,
  GOOGLE_CLOUD_HSM_KEY_ID_PATTERN,
  GOOGLE_CLOUD_HSM_KMS_CLIENT,
} from "./google-cloud-hsm.constants";
import {
  crc32c,
  derToP1363,
  inferSignAlgorithm,
  pemToPublicJwk,
  serializeGoogleAttestation,
  versionFromGoogleKeyId,
} from "./google-cloud-hsm.mapper";
import { loadGoogleCloudKms } from "./google-cloud-hsm.sdk";
import {
  GoogleCloudHsmAttestationEvidence,
  GoogleCloudHsmConfig,
  GoogleCloudHsmCreatedKey,
  GoogleCloudHsmKmsClient,
  GoogleCloudHsmSignAlgorithm,
} from "./google-cloud-hsm.types";

const SHA256_DIGEST_BYTES = 32;
const VERSION_POLL_ATTEMPTS = 20;
const VERSION_POLL_MS = 250;

/**
 * Google Cloud KMS client for Cloud HSM (`protectionLevel` HSM or
 * HSM_SINGLE_TENANT). Private key material never leaves the HSM.
 *
 * Auth: Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS`,
 * GKE workload identity, or `gcloud auth application-default login`).
 *
 * `@google-cloud/kms` is imported only when an enabled call must construct a
 * real client. Test doubles skip that load.
 */
@Injectable()
export class GoogleCloudHsmService {
  private client?: GoogleCloudHsmKmsClient;

  constructor(
    @Inject(GOOGLE_CLOUD_HSM_CONFIG)
    private readonly config: GoogleCloudHsmConfig,
    @Optional()
    @Inject(GOOGLE_CLOUD_HSM_KMS_CLIENT)
    client?: GoogleCloudHsmKmsClient
  ) {
    this.client = client;
  }

  isEnabled(): boolean {
    return this.config.enabled;
  }

  getConfig(): Readonly<GoogleCloudHsmConfig> {
    return this.config;
  }

  toKeyName(identifier: string): string {
    const hash = createHash("sha256")
      .update(identifier)
      .digest("hex")
      .slice(0, 32);
    const name = `${this.config.keyPrefix}${hash}`;
    if (!GOOGLE_CLOUD_HSM_KEY_ID_PATTERN.test(name)) {
      throw new KeyException(
        "Google Cloud HSM key name is not a valid cryptoKeyId"
      );
    }
    return name;
  }

  /**
   * Create a non-exportable Cloud HSM signing key.
   * - ES256 → `EC_SIGN_P256_SHA256`
   * - PS256 → `RSA_SIGN_PSS_4096_SHA256`
   */
  async createSigningKey(
    name: string,
    algorithm: GoogleCloudHsmSignAlgorithm
  ): Promise<GoogleCloudHsmCreatedKey> {
    const client = await this.requireClient();
    const parent = client.keyRingPath(
      this.config.projectId,
      this.config.locationId,
      this.config.keyRingId
    );
    const [created] = await client.createCryptoKey({
      parent,
      cryptoKeyId: name,
      cryptoKey: {
        purpose: "ASYMMETRIC_SIGN",
        versionTemplate: {
          algorithm: GOOGLE_CLOUD_HSM_ALGORITHMS[algorithm],
          protectionLevel: this.config.protectionLevel,
        },
        ...(this.config.protectionLevel === "HSM_SINGLE_TENANT"
          ? { cryptoKeyBackend: this.config.singleTenantHsmInstance }
          : {}),
      },
    });

    const versionName = await this.waitForEnabledVersion(
      created.primary?.name ??
        `${created.name ?? client.cryptoKeyPath(
          this.config.projectId,
          this.config.locationId,
          this.config.keyRingId,
          name
        )}/cryptoKeyVersions/1`
    );
    return this.loadCreatedKey(name, versionName, algorithm);
  }

  /**
   * Sign a pre-computed SHA-256 digest. Cloud KMS ECDSA signatures are DER;
   * this method returns IEEE P1363 for ES256 so JWT / Data Integrity match
   * the software and Azure backends.
   */
  async signDigest(
    keyId: string,
    algorithm: GoogleCloudHsmSignAlgorithm,
    digest: Uint8Array | Buffer
  ): Promise<Uint8Array> {
    this.assertEnabled();
    if (digest.length !== SHA256_DIGEST_BYTES) {
      throw new KeyException(
        `Google ${algorithm} expects a ${SHA256_DIGEST_BYTES}-byte SHA-256 digest, got ${digest.length} bytes`
      );
    }
    const digestBuf = Buffer.from(digest);
    const [response] = await (await this.requireClient()).asymmetricSign({
      name: keyId,
      digest: { sha256: digestBuf },
      digestCrc32c: { value: crc32c(digestBuf) },
    });
    if (response.verifiedDigestCrc32c === false) {
      throw new KeyException("Google Cloud HSM rejected the digest checksum");
    }
    const signature = signatureBytes(response.signature);
    if (
      response.signatureCrc32c?.value != null &&
      Number(response.signatureCrc32c.value) !== crc32c(signature)
    ) {
      throw new KeyException(
        "Google Cloud HSM signature checksum did not match"
      );
    }
    return algorithm === "ES256" ? derToP1363(signature) : signature;
  }

  async signMessage(
    keyId: string,
    algorithm: GoogleCloudHsmSignAlgorithm,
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
  ): Promise<GoogleCloudHsmCreatedKey> {
    const keyId = await this.versionName(name, version);
    return this.loadCreatedKey(name, keyId);
  }

  /**
   * Schedule destruction of the primary key version. Cloud KMS does not
   * delete key material immediately (default 30-day restore window).
   */
  async deleteKey(name: string, version?: string): Promise<void> {
    const keyId = await this.resolveVersionName(name, version);
    await (await this.requireClient()).destroyCryptoKeyVersion({ name: keyId });
  }

  async getKeyAttestation(
    name: string,
    version?: string
  ): Promise<GoogleCloudHsmAttestationEvidence> {
    const keyId = await this.resolveVersionName(name, version);
    const client = await this.requireClient();
    const [meta] = await client.getCryptoKeyVersion({ name: keyId });
    const created = await this.loadCreatedKey(name, keyId);
    return serializeGoogleAttestation({
      keyId,
      publicJwk: created.publicJwk,
      version: created.version,
      created: timestampToIso(meta.createTime),
      attestation: meta.attestation,
    });
  }

  private async loadCreatedKey(
    name: string,
    keyId: string,
    algorithm?: GoogleCloudHsmSignAlgorithm
  ): Promise<GoogleCloudHsmCreatedKey> {
    const [publicKey] = await (await this.requireClient()).getPublicKey({
      name: keyId,
    });
    if (!publicKey.pem) {
      throw new KeyException("Google getPublicKey did not return a PEM");
    }
    if (
      publicKey.pemCrc32c?.value != null &&
      Number(publicKey.pemCrc32c.value) !== crc32c(publicKey.pem)
    ) {
      throw new KeyException(
        "Google Cloud HSM public key checksum did not match"
      );
    }
    const publicJwk = pemToPublicJwk(publicKey.pem);
    return {
      keyId,
      name,
      version: versionFromGoogleKeyId(keyId),
      algorithm: algorithm ?? inferSignAlgorithm(publicKey.algorithm, publicJwk),
      publicJwk,
    };
  }

  private async waitForEnabledVersion(versionName: string): Promise<string> {
    const client = await this.requireClient();
    for (let attempt = 0; attempt < VERSION_POLL_ATTEMPTS; attempt += 1) {
      const [version] = await client.getCryptoKeyVersion({ name: versionName });
      const state = String(version.state ?? "");
      if (state === "ENABLED" || state === "1") {
        return version.name ?? versionName;
      }
      if (state === "GENERATION_FAILED" || state === "8") {
        throw new KeyException(
          "Google Cloud HSM key generation failed"
        );
      }
      await sleep(VERSION_POLL_MS);
    }
    throw new KeyException(
      "Google Cloud HSM key version did not become ENABLED"
    );
  }

  private async resolveVersionName(
    name: string,
    version?: string
  ): Promise<string> {
    if (version) {
      return this.versionName(name, version);
    }
    const client = await this.requireClient();
    const cryptoKeyName = client.cryptoKeyPath(
      this.config.projectId,
      this.config.locationId,
      this.config.keyRingId,
      name
    );
    const [cryptoKey] = await client.getCryptoKey({ name: cryptoKeyName });
    if (!cryptoKey.primary?.name) {
      throw new KeyException(
        `Google Cloud HSM key ${name} has no primary version`
      );
    }
    return cryptoKey.primary.name;
  }

  private async versionName(name: string, version?: string): Promise<string> {
    const client = await this.requireClient();
    return client.cryptoKeyVersionPath(
      this.config.projectId,
      this.config.locationId,
      this.config.keyRingId,
      name,
      version ?? "1"
    );
  }

  private async requireClient(): Promise<GoogleCloudHsmKmsClient> {
    this.assertEnabled();
    if (!this.client) {
      const { KeyManagementServiceClient } = await loadGoogleCloudKms();
      this.client =
        new KeyManagementServiceClient() as unknown as GoogleCloudHsmKmsClient;
    }
    return this.client;
  }

  private assertEnabled(): void {
    if (!this.config.enabled) {
      throw new ConfigurationException(
        "Google Cloud HSM is disabled. Set GOOGLE_CLOUD_HSM_ENABLED=true " +
          "and GOOGLE_CLOUD_HSM_PROJECT_ID / LOCATION / KEY_RING to enable device custody."
      );
    }
  }
}

function signatureBytes(
  signature: Uint8Array | Buffer | string | null | undefined
): Buffer {
  if (!signature) {
    throw new KeyException("Google sign returned an empty signature");
  }
  if (typeof signature === "string") {
    return Buffer.from(signature, "base64");
  }
  return Buffer.from(signature);
}

function timestampToIso(
  value: { seconds?: number | string | null } | string | null | undefined
): string | null {
  if (value == null) {
    return null;
  }
  if (typeof value === "string") {
    return value;
  }
  if (value.seconds == null) {
    return null;
  }
  return new Date(Number(value.seconds) * 1000).toISOString();
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

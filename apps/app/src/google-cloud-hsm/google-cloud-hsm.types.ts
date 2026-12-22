/**
 * Algorithms this service uses against Google Cloud HSM.
 * Cloud HSM has no Ed25519; ES256 (P-256) and PS256 (RSA-PSS 4096) only.
 */
export type GoogleCloudHsmSignAlgorithm = "ES256" | "PS256";

export type GoogleCloudHsmProtectionLevel = "HSM" | "HSM_SINGLE_TENANT";

export interface GoogleCloudHsmConfig {
  /** When false, the module loads but the service refuses Google calls. */
  enabled: boolean;
  projectId: string;
  locationId: string;
  keyRingId: string;
  /** Optional prefix for Cloud KMS crypto key IDs (`[a-zA-Z0-9_-]`). */
  keyPrefix: string;
  protectionLevel: GoogleCloudHsmProtectionLevel;
  /**
   * Required when `protectionLevel` is `HSM_SINGLE_TENANT`.
   * `projects/{project}/locations/{location}/singleTenantHsmInstances/{id}`
   */
  singleTenantHsmInstance: string;
}

export interface GoogleCloudHsmPublicJwk {
  kty: "EC" | "RSA";
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
}

export interface GoogleCloudHsmCreatedKey {
  /** Full version resource name used for sign / public key / destroy. */
  keyId: string;
  name: string;
  version?: string;
  algorithm: GoogleCloudHsmSignAlgorithm;
  publicJwk: GoogleCloudHsmPublicJwk;
}

export interface GoogleCloudHsmAttestationEvidence {
  key: {
    kid?: string;
    kty?: string;
    keyOps?: string[];
    crv?: string;
    x?: string;
    y?: string;
    n?: string;
    e?: string;
  };
  attributes: {
    enabled?: boolean;
    created?: string | Date | null;
    updated?: string | Date | null;
    version?: string;
    attestation?: {
      version?: string;
      certificatePemFile?: string;
      privateKeyAttestation?: string;
      publicKeyAttestation?: string;
    };
  };
}

export interface GoogleCloudHsmModuleOptions {
  enabled?: boolean;
  projectId?: string;
  locationId?: string;
  keyRingId?: string;
  keyPrefix?: string;
  protectionLevel?: GoogleCloudHsmProtectionLevel;
  singleTenantHsmInstance?: string;
}

/** Minimal Cloud KMS client surface used by this module (real SDK or test double). */
export interface GoogleCloudHsmKmsClient {
  keyRingPath(project: string, location: string, keyRing: string): string;
  cryptoKeyPath(
    project: string,
    location: string,
    keyRing: string,
    cryptoKey: string
  ): string;
  cryptoKeyVersionPath(
    project: string,
    location: string,
    keyRing: string,
    cryptoKey: string,
    version: string
  ): string;
  createCryptoKey(request: {
    parent: string;
    cryptoKeyId: string;
    cryptoKey: {
      purpose: string;
      versionTemplate: {
        algorithm: string;
        protectionLevel: string;
      };
      cryptoKeyBackend?: string;
    };
  }): Promise<
    [
      {
        name?: string | null;
        primary?: { name?: string | null; state?: string | number | null } | null;
      },
    ]
  >;
  getCryptoKey(request: { name: string }): Promise<
    [
      {
        name?: string | null;
        primary?: { name?: string | null; state?: string | number | null } | null;
      },
    ]
  >;
  getCryptoKeyVersion(request: { name: string }): Promise<
    [
      {
        name?: string | null;
        state?: string | number | null;
        algorithm?: string | number | null;
        protectionLevel?: string | number | null;
        createTime?: { seconds?: number | string | null } | string | null;
        attestation?: {
          format?: string | number | null;
          content?: Uint8Array | Buffer | string | null;
          certChains?: {
            caviumCerts?: string[] | null;
            googleCardCerts?: string[] | null;
            googlePartitionCerts?: string[] | null;
          } | null;
        } | null;
      },
    ]
  >;
  getPublicKey(request: { name: string }): Promise<
    [
      {
        pem?: string | null;
        name?: string | null;
        pemCrc32c?: { value?: number | string | null } | null;
        algorithm?: string | number | null;
        protectionLevel?: string | number | null;
      },
    ]
  >;
  asymmetricSign(request: {
    name: string;
    digest: { sha256: Buffer };
    digestCrc32c?: { value: number };
  }): Promise<
    [
      {
        signature?: Uint8Array | Buffer | string | null;
        name?: string | null;
        verifiedDigestCrc32c?: boolean | null;
        signatureCrc32c?: { value?: number | string | null } | null;
      },
    ]
  >;
  destroyCryptoKeyVersion(request: { name: string }): Promise<[unknown]>;
}

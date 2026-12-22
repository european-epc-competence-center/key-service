import { createHash, generateKeyPairSync, sign } from "crypto";
import { ConfigurationException, KeyException } from "../types/custom-exceptions";
import { GoogleCloudHsmService } from "./google-cloud-hsm.service";
import { GoogleCloudHsmConfig, GoogleCloudHsmKmsClient } from "./google-cloud-hsm.types";
import { crc32c } from "./google-cloud-hsm.mapper";

const config: GoogleCloudHsmConfig = {
  enabled: true,
  projectId: "my-project-1",
  locationId: "europe-west3",
  keyRingId: "ks",
  keyPrefix: "ks-",
  protectionLevel: "HSM",
  singleTenantHsmInstance: "",
};

function pemAndDer(): { pem: string; der: Buffer } {
  const { publicKey, privateKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  return {
    pem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    der: sign("sha256", Buffer.from("hello"), privateKey),
  };
}

function createClient(
  overrides: Partial<GoogleCloudHsmKmsClient> = {}
): GoogleCloudHsmKmsClient {
  const versionName =
    "projects/my-project-1/locations/europe-west3/keyRings/ks/cryptoKeys/ks-abc/cryptoKeyVersions/1";
  const { pem } = pemAndDer();
  return {
    keyRingPath: () =>
      "projects/my-project-1/locations/europe-west3/keyRings/ks",
    cryptoKeyPath: (_p, _l, _r, key) =>
      `projects/my-project-1/locations/europe-west3/keyRings/ks/cryptoKeys/${key}`,
    cryptoKeyVersionPath: (_p, _l, _r, key, version) =>
      `projects/my-project-1/locations/europe-west3/keyRings/ks/cryptoKeys/${key}/cryptoKeyVersions/${version}`,
    createCryptoKey: jest.fn().mockResolvedValue([
      { name: "cryptoKeys/ks-abc", primary: { name: versionName, state: "ENABLED" } },
    ]),
    getCryptoKey: jest.fn().mockResolvedValue([
      { primary: { name: versionName } },
    ]),
    getCryptoKeyVersion: jest.fn().mockResolvedValue([
      {
        name: versionName,
        state: "ENABLED",
        algorithm: "EC_SIGN_P256_SHA256",
        protectionLevel: "HSM",
        attestation: {
          format: "CAVIUM_V2_COMPRESSED",
          content: Buffer.from("blob"),
          certChains: { caviumCerts: ["pem"] },
        },
      },
    ]),
    getPublicKey: jest.fn().mockResolvedValue([
      { pem, name: versionName, pemCrc32c: { value: crc32c(pem) } },
    ]),
    asymmetricSign: jest.fn(),
    destroyCryptoKeyVersion: jest.fn().mockResolvedValue([{}]),
    ...overrides,
  };
}

describe("GoogleCloudHsmService", () => {
  it("refuses calls when disabled", async () => {
    const service = new GoogleCloudHsmService(
      { ...config, enabled: false },
      createClient()
    );
    await expect(service.createSigningKey("k1", "ES256")).rejects.toThrow(
      ConfigurationException
    );
  });

  it("creates an HSM P-256 key and returns the public JWK", async () => {
    const client = createClient();
    const service = new GoogleCloudHsmService(config, client);
    const created = await service.createSigningKey("ks-abc", "ES256");
    expect(client.createCryptoKey).toHaveBeenCalledWith(
      expect.objectContaining({
        cryptoKeyId: "ks-abc",
        cryptoKey: expect.objectContaining({
          purpose: "ASYMMETRIC_SIGN",
          versionTemplate: {
            algorithm: "EC_SIGN_P256_SHA256",
            protectionLevel: "HSM",
          },
        }),
      })
    );
    expect(created.algorithm).toBe("ES256");
    expect(created.publicJwk.kty).toBe("EC");
    expect(created.keyId).toContain("cryptoKeyVersions/1");
  });

  it("signs a digest and returns P1363 for ES256", async () => {
    const { der } = pemAndDer();
    const client = createClient({
      asymmetricSign: jest.fn().mockResolvedValue([
        {
          signature: der,
          signatureCrc32c: { value: crc32c(der) },
          verifiedDigestCrc32c: true,
        },
      ]),
    });
    const service = new GoogleCloudHsmService(config, client);
    const digest = createHash("sha256").update("hello").digest();
    const signature = await service.signDigest("kid", "ES256", digest);
    expect(signature.length).toBe(64);
  });

  it("rejects a short digest", async () => {
    const service = new GoogleCloudHsmService(config, createClient());
    await expect(
      service.signDigest("kid", "ES256", Buffer.from("short"))
    ).rejects.toThrow(KeyException);
  });

  it("schedules destruction of the primary version", async () => {
    const client = createClient();
    const service = new GoogleCloudHsmService(config, client);
    await service.deleteKey("ks-abc");
    expect(client.destroyCryptoKeyVersion).toHaveBeenCalled();
  });

  it("returns Cloud HSM attestation evidence", async () => {
    const service = new GoogleCloudHsmService(config, createClient());
    const evidence = await service.getKeyAttestation("ks-abc", "1");
    expect(evidence.attributes.attestation?.privateKeyAttestation).toBeTruthy();
  });
});

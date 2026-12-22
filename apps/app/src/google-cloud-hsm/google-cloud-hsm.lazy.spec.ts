import { generateKeyPairSync } from "crypto";
import { ConfigurationException } from "../types/custom-exceptions";
import { crc32c } from "./google-cloud-hsm.mapper";
import { GoogleCloudHsmService } from "./google-cloud-hsm.service";
import {
  GoogleCloudHsmConfig,
  GoogleCloudHsmKmsClient,
} from "./google-cloud-hsm.types";

const loadGoogleCloudKms = jest.fn();

jest.mock("./google-cloud-hsm.sdk", () => ({
  loadGoogleCloudKms: (...args: unknown[]) => loadGoogleCloudKms(...args),
}));

const enabledConfig: GoogleCloudHsmConfig = {
  enabled: true,
  projectId: "my-project-1",
  locationId: "europe-west3",
  keyRingId: "ks",
  keyPrefix: "ks-",
  protectionLevel: "HSM",
  singleTenantHsmInstance: "",
};

function pem(): string {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

function createClient(): GoogleCloudHsmKmsClient {
  const versionName =
    "projects/my-project-1/locations/europe-west3/keyRings/ks/cryptoKeys/ks-abc/cryptoKeyVersions/1";
  const publicPem = pem();
  return {
    keyRingPath: () =>
      "projects/my-project-1/locations/europe-west3/keyRings/ks",
    cryptoKeyPath: (_p, _l, _r, key) =>
      `projects/my-project-1/locations/europe-west3/keyRings/ks/cryptoKeys/${key}`,
    cryptoKeyVersionPath: (_p, _l, _r, key, version) =>
      `projects/my-project-1/locations/europe-west3/keyRings/ks/cryptoKeys/${key}/cryptoKeyVersions/${version}`,
    createCryptoKey: jest.fn().mockResolvedValue([
      {
        name: "cryptoKeys/ks-abc",
        primary: { name: versionName, state: "ENABLED" },
      },
    ]),
    getCryptoKey: jest.fn().mockResolvedValue([{ primary: { name: versionName } }]),
    getCryptoKeyVersion: jest.fn().mockResolvedValue([
      { name: versionName, state: "ENABLED", algorithm: "EC_SIGN_P256_SHA256" },
    ]),
    getPublicKey: jest.fn().mockResolvedValue([
      { pem: publicPem, name: versionName, pemCrc32c: { value: crc32c(publicPem) } },
    ]),
    asymmetricSign: jest.fn(),
    destroyCryptoKeyVersion: jest.fn().mockResolvedValue([{}]),
  };
}

describe("GoogleCloudHsmService SDK loading", () => {
  beforeEach(() => {
    loadGoogleCloudKms.mockReset();
  });

  it("does not load Cloud KMS when the backend is disabled", async () => {
    const service = new GoogleCloudHsmService({
      ...enabledConfig,
      enabled: false,
    });

    expect(service.isEnabled()).toBe(false);
    await expect(service.createSigningKey("ks-abc", "ES256")).rejects.toThrow(
      ConfigurationException
    );
    expect(loadGoogleCloudKms).not.toHaveBeenCalled();
  });

  it("does not load Cloud KMS when a test double is injected", async () => {
    const client = createClient();
    const service = new GoogleCloudHsmService(enabledConfig, client);

    await service.createSigningKey("ks-abc", "ES256");
    expect(client.createCryptoKey).toHaveBeenCalled();
    expect(loadGoogleCloudKms).not.toHaveBeenCalled();
  });

  it("loads Cloud KMS only when an enabled call needs a real client", async () => {
    const client = createClient();
    const KeyManagementServiceClient = jest.fn().mockImplementation(() => client);
    loadGoogleCloudKms.mockResolvedValue({ KeyManagementServiceClient });

    const service = new GoogleCloudHsmService(enabledConfig);
    await service.createSigningKey("ks-abc", "ES256");

    expect(loadGoogleCloudKms).toHaveBeenCalledTimes(1);
    expect(KeyManagementServiceClient).toHaveBeenCalledTimes(1);
  });
});

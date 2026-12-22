import { KeyBackendId } from "../types/key-backend.enum";
import { SignatureType } from "../types/key-types.enum";
import { KeyType } from "../types/key-format.enum";
import {
  ConfigurationException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { KeyService } from "./key.service";
import { KeyBackendRegistry } from "../key-backends/key-backend.registry";
import { SoftwareKeyBackend } from "../software-keys/software-key.backend";
import { SoftwareKeyService } from "../software-keys/software-key.service";
import { GoogleCloudHsmBackend } from "../google-cloud-hsm/google-cloud-hsm.backend";

describe("KeyService Google Cloud HSM backend", () => {
  const identifier = "did:web:example.com#g1";
  const secrets = ["secret-1"];
  const publicJwk = {
    kty: "EC" as const,
    crv: "P-256",
    x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  };

  afterEach(() => {
    delete process.env.KEY_BACKEND;
  });

  function createService(overrides: {
    googleEnabled?: boolean;
    createSigningKey?: jest.Mock;
    storeHsmKey?: jest.Mock;
  } = {}) {
    const keyStorageService = {
      storeHsmKey:
        overrides.storeHsmKey ?? jest.fn().mockResolvedValue({ id: "row" }),
      authorizeKeyAccess: jest.fn(),
      retrieveKey: jest.fn(),
      isHsmBackend: (backend: KeyBackendId) =>
        backend === KeyBackendId.GOOGLE_CLOUD_HSM ||
        backend === KeyBackendId.AZURE_MANAGED_HSM,
      deleteKey: jest.fn(),
      updateAttestation: jest.fn(),
    };
    const googleCloudHsmService = {
      isEnabled: jest.fn().mockReturnValue(overrides.googleEnabled !== false),
      toKeyName: jest.fn().mockReturnValue("ks-abc"),
      createSigningKey:
        overrides.createSigningKey ??
        jest.fn().mockResolvedValue({
          keyId:
            "projects/p/locations/l/keyRings/r/cryptoKeys/ks-abc/cryptoKeyVersions/1",
          name: "ks-abc",
          publicJwk,
        }),
      signMessage: jest.fn(),
      deleteKey: jest.fn(),
      getKeyAttestation: jest.fn(),
    };
    const software = new SoftwareKeyBackend(
      new SoftwareKeyService(),
      { attest: jest.fn() } as any
    );
    const google = new GoogleCloudHsmBackend(googleCloudHsmService as any);
    const registry = new KeyBackendRegistry(software, undefined, google);
    const service = new KeyService(
      keyStorageService as any,
      {} as any,
      registry
    );
    return { service, keyStorageService, googleCloudHsmService };
  }

  it("rejects Ed25519 on the Google backend", async () => {
    process.env.KEY_BACKEND = "google-cloud-hsm";
    const { service } = createService();
    await expect(
      service.generateKeyPair(
        SignatureType.ED25519_2020,
        KeyType.MULTIKEY,
        identifier,
        secrets
      )
    ).rejects.toThrow(UnsupportedException);
  });

  it("requires Google Cloud HSM to be enabled", async () => {
    process.env.KEY_BACKEND = "google-cloud-hsm";
    const { service } = createService({ googleEnabled: false });
    await expect(
      service.generateKeyPair(
        SignatureType.ES256,
        KeyType.MULTIKEY,
        identifier,
        secrets
      )
    ).rejects.toThrow(ConfigurationException);
  });
});

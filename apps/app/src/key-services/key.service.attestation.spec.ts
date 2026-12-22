import { KeyBackendId } from "../types/key-backend.enum";
import {
  ConfigurationException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { KeyService } from "./key.service";
import { KeyBackendRegistry } from "../key-backends/key-backend.registry";
import { SoftwareKeyBackend } from "../software-keys/software-key.backend";
import { SoftwareKeyService } from "../software-keys/software-key.service";
import { AzureManagedHsmBackend } from "../azure-managed-hsm/azure-managed-hsm.backend";

describe("KeyService.getKeyAttestation", () => {
  const identifier = "did:web:example.com#key-1";
  const secrets = ["secret-1"];

  beforeEach(() => {
    process.env.SOFTWARE_KEY_ATTESTATION_ENABLED = "true";
    process.env.KEY_BACKEND = "software";
    delete process.env.AZURE_MANAGED_HSM_ENABLED;
    delete process.env.AZURE_MANAGED_HSM_URL;
    delete process.env.GOOGLE_CLOUD_HSM_ENABLED;
  });

  afterEach(() => {
    delete process.env.SOFTWARE_KEY_ATTESTATION_ENABLED;
    delete process.env.KEY_BACKEND;
  });
  const evidence = {
    key: { kid: "https://hsm/keys/k1/v1" },
    attributes: {
      attestation: { certificatePemFile: "abc" },
    },
  };

  function createService(overrides: {
    row?: Record<string, unknown>;
    azureEnabled?: boolean;
    getKeyAttestation?: jest.Mock;
    attest?: jest.Mock;
    publicKey?: string;
    privateKey?: string;
  }) {
    const row = {
      backend: KeyBackendId.AZURE_MANAGED_HSM,
      id: "row-1",
      signatureType: "Ed25519",
      createdAt: new Date("2026-02-01T00:00:00.000Z"),
      azureKeyId: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      azureKeyName: "k1",
      googleKeyId: null,
      googleKeyName: null,
      attestation: null,
      attestationFetchedAt: null,
      ...overrides.row,
    };
    const keyStorageService = {
      authorizeKeyAccess: jest.fn().mockResolvedValue({
        row,
        publicKey: overrides.publicKey ?? "zPub",
        privateKey: overrides.privateKey,
      }),
      updateAttestation: jest.fn().mockResolvedValue(row),
    };
    const azureManagedHsmService = {
      isEnabled: jest.fn().mockReturnValue(overrides.azureEnabled !== false),
      getKeyAttestation:
        overrides.getKeyAttestation ?? jest.fn().mockResolvedValue(evidence),
    };
    const softwareKeyAttestation = {
      attest: overrides.attest ?? jest.fn().mockResolvedValue(evidence),
    };
    const software = new SoftwareKeyBackend(
      new SoftwareKeyService(),
      softwareKeyAttestation as any
    );
    const azure = new AzureManagedHsmBackend(azureManagedHsmService as any);
    const registry = new KeyBackendRegistry(software, azure);
    const service = new KeyService(
      keyStorageService as any,
      {} as any,
      registry
    );
    return {
      service,
      keyStorageService,
      azureManagedHsmService,
      softwareKeyAttestation,
    };
  }

  it("returns cached attestation without calling Azure when refresh is false", async () => {
    const fetchedAt = new Date("2026-03-01T00:00:00.000Z");
    const { service, azureManagedHsmService, softwareKeyAttestation } =
      createService({
        row: {
          attestation: JSON.stringify(evidence),
          attestationFetchedAt: fetchedAt,
        },
      });

    const result = await service.getKeyAttestation(identifier, secrets, false);
    expect(result.refreshed).toBe(false);
    expect(result.attestation).toEqual(evidence);
    expect(result.attestationFetchedAt).toBe(fetchedAt.toISOString());
    expect(azureManagedHsmService.getKeyAttestation).not.toHaveBeenCalled();
    expect(softwareKeyAttestation.attest).not.toHaveBeenCalled();
  });

  it("fetches from Azure, caches, and marks refreshed", async () => {
    const getKeyAttestation = jest.fn().mockResolvedValue(evidence);
    const { service, keyStorageService, azureManagedHsmService } =
      createService({ getKeyAttestation });

    const result = await service.getKeyAttestation(identifier, secrets, true);
    expect(azureManagedHsmService.getKeyAttestation).toHaveBeenCalledWith(
      "k1",
      "v1"
    );
    expect(keyStorageService.updateAttestation).toHaveBeenCalled();
    expect(result).toMatchObject({
      backend: KeyBackendId.AZURE_MANAGED_HSM,
      identifier,
      azureKeyName: "k1",
      attestation: evidence,
      refreshed: true,
    });
    expect(result.attestationFetchedAt).toEqual(expect.any(String));
  });

  it("issues a software attestation without calling Azure", async () => {
    const attest = jest.fn().mockResolvedValue(evidence);
    const { service, keyStorageService, azureManagedHsmService } =
      createService({
        attest,
        publicKey: "zPub",
        privateKey: "zSecret",
        row: {
          backend: KeyBackendId.SOFTWARE,
          azureKeyName: null,
          azureKeyId: null,
        },
      });

    const result = await service.getKeyAttestation(identifier, secrets);
    expect(azureManagedHsmService.getKeyAttestation).not.toHaveBeenCalled();
    expect(attest).toHaveBeenCalledWith(
      expect.objectContaining({
        kid: identifier,
        signatureType: "Ed25519",
        publicKeyMultibase: "zPub",
        version: "row-1",
      })
    );
    expect(JSON.stringify(attest.mock.calls[0][0])).not.toContain("zSecret");
    expect(keyStorageService.updateAttestation).toHaveBeenCalled();
    expect(result).toMatchObject({
      backend: KeyBackendId.SOFTWARE,
      identifier,
      azureKeyId: null,
      azureKeyName: null,
      attestation: evidence,
      refreshed: true,
    });
  });

  it("returns a cached software attestation without signing again", async () => {
    const fetchedAt = new Date("2026-03-01T00:00:00.000Z");
    const { service, softwareKeyAttestation } = createService({
      row: {
        backend: KeyBackendId.SOFTWARE,
        azureKeyName: null,
        azureKeyId: null,
        attestation: JSON.stringify(evidence),
        attestationFetchedAt: fetchedAt,
      },
    });

    const result = await service.getKeyAttestation(identifier, secrets, false);
    expect(softwareKeyAttestation.attest).not.toHaveBeenCalled();
    expect(result.backend).toBe(KeyBackendId.SOFTWARE);
    expect(result.refreshed).toBe(false);
    expect(result.attestation).toEqual(evidence);
  });

  it("requires Azure Managed HSM to be enabled when refreshing an HSM key", async () => {
    const { service } = createService({ azureEnabled: false });
    await expect(
      service.getKeyAttestation(identifier, secrets, true)
    ).rejects.toThrow(ConfigurationException);
  });

  it("refuses software attestation when the feature is disabled", async () => {
    process.env.SOFTWARE_KEY_ATTESTATION_ENABLED = "false";
    const { service, softwareKeyAttestation } = createService({
      row: {
        backend: KeyBackendId.SOFTWARE,
        azureKeyName: null,
        azureKeyId: null,
      },
    });
    await expect(
      service.getKeyAttestation(identifier, secrets)
    ).rejects.toThrow(UnsupportedException);
    expect(softwareKeyAttestation.attest).not.toHaveBeenCalled();
  });

  it("rejects an unknown backend", async () => {
    const { service } = createService({
      row: { backend: "other", azureKeyName: null },
    });
    await expect(
      service.getKeyAttestation(identifier, secrets)
    ).rejects.toThrow(UnsupportedException);
  });
});

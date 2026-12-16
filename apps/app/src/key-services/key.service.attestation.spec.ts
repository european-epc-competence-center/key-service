import { KeyBackendId } from "../types/key-backend.enum";
import {
  ConfigurationException,
  UnsupportedException,
} from "../types/custom-exceptions";
import { KeyService } from "./key.service";

describe("KeyService.getKeyAttestation", () => {
  const identifier = "did:web:example.com#key-1";
  const secrets = ["secret-1"];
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
  }) {
    const row = {
      backend: KeyBackendId.AZURE_MANAGED_HSM,
      azureKeyId: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      azureKeyName: "k1",
      attestation: null,
      attestationFetchedAt: null,
      ...overrides.row,
    };
    const keyStorageService = {
      authorizeKeyAccess: jest.fn().mockResolvedValue({ row, publicKey: "zPub" }),
      updateAttestation: jest.fn().mockResolvedValue(row),
    };
    const azureManagedHsmService = {
      isEnabled: jest.fn().mockReturnValue(overrides.azureEnabled !== false),
      getKeyAttestation:
        overrides.getKeyAttestation ??
        jest.fn().mockResolvedValue(evidence),
    };
    const service = new KeyService(
      keyStorageService as any,
      {} as any,
      azureManagedHsmService as any
    );
    return { service, keyStorageService, azureManagedHsmService };
  }

  it("returns cached attestation without calling Azure when refresh is false", async () => {
    const fetchedAt = new Date("2026-03-01T00:00:00.000Z");
    const { service, azureManagedHsmService } = createService({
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

  it("rejects software-backed keys", async () => {
    const { service } = createService({
      row: { backend: KeyBackendId.SOFTWARE, azureKeyName: null },
    });
    await expect(
      service.getKeyAttestation(identifier, secrets)
    ).rejects.toThrow(UnsupportedException);
  });

  it("requires Azure Managed HSM to be enabled when refreshing", async () => {
    const { service } = createService({ azureEnabled: false });
    await expect(
      service.getKeyAttestation(identifier, secrets, true)
    ).rejects.toThrow(ConfigurationException);
  });
});

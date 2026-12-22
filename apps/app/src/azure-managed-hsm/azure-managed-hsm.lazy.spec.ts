import { ConfigurationException } from "../types/custom-exceptions";
import { AzureManagedHsmService } from "./azure-managed-hsm.service";
import { AzureManagedHsmConfig } from "./azure-managed-hsm.types";

const loadAzureIdentity = jest.fn();
const loadAzureKeyVaultKeys = jest.fn();

jest.mock("./azure-managed-hsm.sdk", () => ({
  loadAzureIdentity: (...args: unknown[]) => loadAzureIdentity(...args),
  loadAzureKeyVaultKeys: (...args: unknown[]) => loadAzureKeyVaultKeys(...args),
}));

const enabledConfig: AzureManagedHsmConfig = {
  enabled: true,
  url: "https://myhsm.managedhsm.azure.net",
  keyPrefix: "",
};

describe("AzureManagedHsmService SDK loading", () => {
  beforeEach(() => {
    loadAzureIdentity.mockReset();
    loadAzureKeyVaultKeys.mockReset();
  });

  it("does not load Azure SDKs when the backend is disabled", async () => {
    const service = new AzureManagedHsmService({
      enabled: false,
      url: "",
      keyPrefix: "",
    });

    expect(service.isEnabled()).toBe(false);
    await expect(service.createSigningKey("k1", "ES256")).rejects.toThrow(
      ConfigurationException
    );
    expect(loadAzureIdentity).not.toHaveBeenCalled();
    expect(loadAzureKeyVaultKeys).not.toHaveBeenCalled();
  });

  it("does not load Azure SDKs when test doubles are injected", async () => {
    const createKey = jest.fn().mockResolvedValue({
      id: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      keyType: "EC-HSM",
      properties: { version: "v1" },
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from("x-bytes"),
        y: Buffer.from("y-bytes"),
      },
    });
    const service = new AzureManagedHsmService(
      enabledConfig,
      undefined,
      { createKey } as any
    );

    await service.createSigningKey("k1", "ES256");
    expect(createKey).toHaveBeenCalled();
    expect(loadAzureIdentity).not.toHaveBeenCalled();
    expect(loadAzureKeyVaultKeys).not.toHaveBeenCalled();
  });

  it("loads Azure SDKs only when an enabled call needs a real client", async () => {
    const createKey = jest.fn().mockResolvedValue({
      id: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      keyType: "EC-HSM",
      properties: { version: "v1" },
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from("x-bytes"),
        y: Buffer.from("y-bytes"),
      },
    });
    const KeyClient = jest.fn().mockImplementation(() => ({ createKey }));
    const DefaultAzureCredential = jest.fn().mockImplementation(() => ({}));
    loadAzureIdentity.mockResolvedValue({ DefaultAzureCredential });
    loadAzureKeyVaultKeys.mockResolvedValue({ KeyClient });

    const service = new AzureManagedHsmService(enabledConfig);
    await service.createSigningKey("k1", "ES256");

    expect(loadAzureIdentity).toHaveBeenCalledTimes(1);
    expect(loadAzureKeyVaultKeys).toHaveBeenCalledTimes(1);
    expect(DefaultAzureCredential).toHaveBeenCalledTimes(1);
    expect(KeyClient).toHaveBeenCalledWith(
      enabledConfig.url,
      expect.any(Object)
    );
  });
});

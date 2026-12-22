import { loadAzureIdentity, loadAzureKeyVaultKeys } from "./azure-managed-hsm.sdk";

describe("azure-managed-hsm.sdk", () => {
  it("loads Azure identity and Key Vault keys on demand", async () => {
    const identity = await loadAzureIdentity();
    const keys = await loadAzureKeyVaultKeys();

    expect(typeof identity.DefaultAzureCredential).toBe("function");
    expect(typeof keys.KeyClient).toBe("function");
    expect(typeof keys.CryptographyClient).toBe("function");
  });

  it("reuses the same module promise", async () => {
    const first = loadAzureKeyVaultKeys();
    const second = loadAzureKeyVaultKeys();
    expect(second).toBe(first);
    await first;
  });
});

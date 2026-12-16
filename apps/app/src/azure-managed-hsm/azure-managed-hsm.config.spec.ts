import { ConfigurationException } from "../types/custom-exceptions";
import { loadAzureManagedHsmConfig } from "./azure-managed-hsm.config";

describe("loadAzureManagedHsmConfig", () => {
  const hsmUrl = "https://myhsm.managedhsm.azure.net";

  it("defaults to disabled with empty env", () => {
    expect(loadAzureManagedHsmConfig({}, {})).toEqual({
      enabled: false,
      url: "",
      keyPrefix: "",
    });
  });

  it("enables when URL is set and ENABLED is unset", () => {
    expect(
      loadAzureManagedHsmConfig(
        {},
        { AZURE_MANAGED_HSM_URL: hsmUrl, AZURE_MANAGED_HSM_KEY_PREFIX: "cw-" }
      )
    ).toEqual({
      enabled: true,
      url: hsmUrl,
      keyPrefix: "cw-",
    });
  });

  it("stays disabled when ENABLED=false even if URL is set", () => {
    expect(
      loadAzureManagedHsmConfig(
        {},
        {
          AZURE_MANAGED_HSM_ENABLED: "false",
          AZURE_MANAGED_HSM_URL: hsmUrl,
        }
      )
    ).toEqual({
      enabled: false,
      url: hsmUrl,
      keyPrefix: "",
    });
  });

  it("throws when enabled without URL", () => {
    expect(() =>
      loadAzureManagedHsmConfig({}, { AZURE_MANAGED_HSM_ENABLED: "true" })
    ).toThrow(ConfigurationException);
  });

  it("rejects standard Key Vault URLs", () => {
    expect(() =>
      loadAzureManagedHsmConfig(
        {},
        { AZURE_MANAGED_HSM_URL: "https://myvault.vault.azure.net" }
      )
    ).toThrow(/managedhsm\.azure\.net/);
  });

  it("rejects hostnames that only suffix-match without a dot boundary", () => {
    expect(() =>
      loadAzureManagedHsmConfig(
        {},
        { AZURE_MANAGED_HSM_URL: "https://evilmanagedhsm.azure.net" }
      )
    ).toThrow(/managedhsm\.azure\.net/);
  });

  it("rejects invalid key prefixes", () => {
    expect(() =>
      loadAzureManagedHsmConfig(
        {},
        {
          AZURE_MANAGED_HSM_URL: hsmUrl,
          AZURE_MANAGED_HSM_KEY_PREFIX: "bad_prefix!",
        }
      )
    ).toThrow(/KEY_PREFIX/);
  });

  it("prefers explicit module options over env", () => {
    expect(
      loadAzureManagedHsmConfig(
        { enabled: false, url: hsmUrl, keyPrefix: "opt-" },
        {
          AZURE_MANAGED_HSM_ENABLED: "true",
          AZURE_MANAGED_HSM_URL: "https://other.managedhsm.azure.net",
          AZURE_MANAGED_HSM_KEY_PREFIX: "env-",
        }
      )
    ).toEqual({
      enabled: false,
      url: hsmUrl,
      keyPrefix: "opt-",
    });
  });
});

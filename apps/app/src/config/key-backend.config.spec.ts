import { ConfigurationException } from "../types/custom-exceptions";
import { KeyBackendId } from "../types/key-backend.enum";
import {
  loadKeyBackend,
  loadKeyCustodyConfig,
} from "./key-backend.config";

describe("loadKeyBackend", () => {
  it("defaults to software", () => {
    expect(loadKeyBackend({})).toBe(KeyBackendId.SOFTWARE);
  });

  it("accepts google-cloud-hsm", () => {
    expect(loadKeyBackend({ KEY_BACKEND: "google-cloud-hsm" })).toBe(
      KeyBackendId.GOOGLE_CLOUD_HSM
    );
  });

  it("rejects an unknown backend", () => {
    expect(() => loadKeyBackend({ KEY_BACKEND: "softhsm" })).toThrow(
      ConfigurationException
    );
  });
});

describe("loadKeyCustodyConfig", () => {
  const azure = {
    KEY_BACKEND: "azure-managed-hsm",
    AZURE_MANAGED_HSM_URL: "https://myhsm.managedhsm.azure.net",
  };
  const google = {
    KEY_BACKEND: "google-cloud-hsm",
    GOOGLE_CLOUD_HSM_PROJECT_ID: "my-project-1",
    GOOGLE_CLOUD_HSM_LOCATION: "europe-west3",
    GOOGLE_CLOUD_HSM_KEY_RING: "key-service",
  };

  it("defaults to software with export enabled and attestation off", () => {
    expect(loadKeyCustodyConfig({})).toEqual({
      backend: KeyBackendId.SOFTWARE,
      softwareKeyAttestationEnabled: false,
      keyExportEnabled: true,
    });
  });

  it("disables export when software attestation is enabled", () => {
    expect(
      loadKeyCustodyConfig({ SOFTWARE_KEY_ATTESTATION_ENABLED: "true" })
    ).toEqual({
      backend: KeyBackendId.SOFTWARE,
      softwareKeyAttestationEnabled: true,
      keyExportEnabled: false,
    });
  });

  it("rejects Azure and Google enabled together", () => {
    expect(() =>
      loadKeyCustodyConfig({
        ...azure,
        GOOGLE_CLOUD_HSM_PROJECT_ID: google.GOOGLE_CLOUD_HSM_PROJECT_ID,
        GOOGLE_CLOUD_HSM_LOCATION: google.GOOGLE_CLOUD_HSM_LOCATION,
        GOOGLE_CLOUD_HSM_KEY_RING: google.GOOGLE_CLOUD_HSM_KEY_RING,
      })
    ).toThrow(ConfigurationException);
  });

  it("rejects an enabled HSM while KEY_BACKEND stays software", () => {
    expect(() =>
      loadKeyCustodyConfig({
        AZURE_MANAGED_HSM_URL: azure.AZURE_MANAGED_HSM_URL,
      })
    ).toThrow(ConfigurationException);
  });

  it("rejects software attestation on an HSM backend", () => {
    expect(() =>
      loadKeyCustodyConfig({
        ...google,
        SOFTWARE_KEY_ATTESTATION_ENABLED: "true",
      })
    ).toThrow(ConfigurationException);
  });
});

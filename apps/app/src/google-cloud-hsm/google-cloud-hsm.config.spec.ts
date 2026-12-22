import { ConfigurationException } from "../types/custom-exceptions";
import { loadGoogleCloudHsmConfig } from "./google-cloud-hsm.config";

describe("loadGoogleCloudHsmConfig", () => {
  const locator = {
    GOOGLE_CLOUD_HSM_PROJECT_ID: "my-project-1",
    GOOGLE_CLOUD_HSM_LOCATION: "europe-west3",
    GOOGLE_CLOUD_HSM_KEY_RING: "key-service",
  };

  it("defaults to disabled with empty env", () => {
    expect(loadGoogleCloudHsmConfig({}, {})).toMatchObject({
      enabled: false,
      protectionLevel: "HSM",
    });
  });

  it("enables when project, location, and key ring are set", () => {
    expect(loadGoogleCloudHsmConfig({}, locator)).toMatchObject({
      enabled: true,
      projectId: "my-project-1",
      locationId: "europe-west3",
      keyRingId: "key-service",
    });
  });

  it("stays disabled when ENABLED=false even if locators are set", () => {
    expect(
      loadGoogleCloudHsmConfig(
        {},
        { ...locator, GOOGLE_CLOUD_HSM_ENABLED: "false" }
      ).enabled
    ).toBe(false);
  });

  it("requires locators when enabled", () => {
    expect(() =>
      loadGoogleCloudHsmConfig({}, { GOOGLE_CLOUD_HSM_ENABLED: "true" })
    ).toThrow(ConfigurationException);
  });

  it("requires a single-tenant instance for hsm-single-tenant", () => {
    expect(() =>
      loadGoogleCloudHsmConfig(
        {},
        {
          ...locator,
          GOOGLE_CLOUD_HSM_PROTECTION_LEVEL: "hsm-single-tenant",
        }
      )
    ).toThrow(ConfigurationException);
  });
});

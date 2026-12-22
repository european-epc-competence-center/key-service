import { GoogleCloudHsmBackend } from "./google-cloud-hsm.backend";
import { SignatureType } from "../types/key-types.enum";
import { KeyBackendId } from "../types/key-backend.enum";
import { ConfigurationException } from "../types/custom-exceptions";

describe("GoogleCloudHsmBackend", () => {
  it("supports ES256 and PS256 only", () => {
    const backend = new GoogleCloudHsmBackend({
      isEnabled: () => true,
    } as any);
    expect(backend.id).toBe(KeyBackendId.GOOGLE_CLOUD_HSM);
    expect(backend.supports(SignatureType.ES256)).toBe(true);
    expect(backend.supports(SignatureType.PS256)).toBe(true);
    expect(backend.supports(SignatureType.ED25519_2020)).toBe(false);
  });

  it("refuses generate when Google Cloud HSM is disabled", async () => {
    const backend = new GoogleCloudHsmBackend({
      isEnabled: () => false,
    } as any);
    await expect(
      backend.generate(SignatureType.ES256, "did:web:example.com#k1")
    ).rejects.toThrow(ConfigurationException);
  });
});

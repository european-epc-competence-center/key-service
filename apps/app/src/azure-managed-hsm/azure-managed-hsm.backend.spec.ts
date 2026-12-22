import { AzureManagedHsmBackend } from "./azure-managed-hsm.backend";
import { SignatureType } from "../types/key-types.enum";
import { KeyBackendId } from "../types/key-backend.enum";
import { ConfigurationException } from "../types/custom-exceptions";

describe("AzureManagedHsmBackend", () => {
  it("supports ES256 and PS256 only", () => {
    const backend = new AzureManagedHsmBackend({
      isEnabled: () => true,
    } as any);
    expect(backend.id).toBe(KeyBackendId.AZURE_MANAGED_HSM);
    expect(backend.supports(SignatureType.ES256)).toBe(true);
    expect(backend.supports(SignatureType.PS256)).toBe(true);
    expect(backend.supports(SignatureType.ED25519_2020)).toBe(false);
  });

  it("refuses generate when Azure is disabled", async () => {
    const backend = new AzureManagedHsmBackend({
      isEnabled: () => false,
    } as any);
    await expect(
      backend.generate(SignatureType.ES256, "did:web:example.com#k1")
    ).rejects.toThrow(ConfigurationException);
  });
});

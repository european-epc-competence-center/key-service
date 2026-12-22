import { loadGoogleCloudKms } from "./google-cloud-hsm.sdk";

describe("google-cloud-hsm.sdk", () => {
  it("loads Cloud KMS on demand", async () => {
    const kms = await loadGoogleCloudKms();
    expect(typeof kms.KeyManagementServiceClient).toBe("function");
  });

  it("reuses the same module promise", async () => {
    const first = loadGoogleCloudKms();
    const second = loadGoogleCloudKms();
    expect(second).toBe(first);
    await first;
  });
});

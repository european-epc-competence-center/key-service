import { SoftwareKeyBackend } from "./software-key.backend";
import { SoftwareKeyService } from "./software-key.service";
import { KeyBackendId } from "../types/key-backend.enum";
import { SignatureType } from "../types/key-types.enum";

describe("SoftwareKeyBackend", () => {
  const attest = jest.fn().mockResolvedValue({ key: {}, attributes: {} });
  const backend = new SoftwareKeyBackend(new SoftwareKeyService(), {
    attest,
  } as any);

  it("supports Ed25519, ES256, and PS256", () => {
    expect(backend.id).toBe(KeyBackendId.SOFTWARE);
    expect(backend.isAvailable()).toBe(true);
    expect(backend.supports(SignatureType.ED25519_2020)).toBe(true);
    expect(backend.supports(SignatureType.ES256)).toBe(true);
    expect(backend.supports(SignatureType.PS256)).toBe(true);
  });

  it("generates software key material with a private key", async () => {
    const created = await backend.generate(
      SignatureType.ES256,
      "did:web:example.com#k1"
    );
    expect(created.publicKeyMultibase).toEqual(expect.any(String));
    expect(created.privateKeyMultibase).toEqual(expect.any(String));
  });

  it("does not call a remote delete", async () => {
    await expect(
      backend.deleteRemote({} as any, "did:web:example.com#k1")
    ).resolves.toBeUndefined();
  });
});

import { createHash } from "crypto";
import { ConfigurationException, KeyException } from "../types/custom-exceptions";
import {
  AZURE_MANAGED_HSM_CONFIG,
  AZURE_MANAGED_HSM_CREDENTIAL,
  AZURE_MANAGED_HSM_CRYPTO_FACTORY,
  AZURE_MANAGED_HSM_KEY_CLIENT,
} from "./azure-managed-hsm.constants";
import { bytesToBase64Url } from "./azure-managed-hsm.mapper";
import { AzureManagedHsmService } from "./azure-managed-hsm.service";
import { AzureManagedHsmConfig } from "./azure-managed-hsm.types";

function createService(
  config: AzureManagedHsmConfig,
  deps: {
    keyClient?: object;
    credential?: object;
    cryptoFactory?: (keyId: string, credential: unknown) => { sign: jest.Mock };
  } = {}
): AzureManagedHsmService {
  return new AzureManagedHsmService(
    config,
    deps.credential as any,
    deps.keyClient as any,
    deps.cryptoFactory as any
  );
}

describe("AzureManagedHsmService", () => {
  const baseConfig: AzureManagedHsmConfig = {
    enabled: true,
    url: "https://myhsm.managedhsm.azure.net",
    keyPrefix: "ks-",
  };

  it("reports disabled and refuses calls when not enabled", async () => {
    const service = createService({
      enabled: false,
      url: "",
      keyPrefix: "",
    });
    expect(service.isEnabled()).toBe(false);
    await expect(service.createSigningKey("a", "ES256")).rejects.toThrow(
      ConfigurationException
    );
  });

  it("hashes identifiers into stable Azure key names with prefix", () => {
    const service = createService(baseConfig);
    const name = service.toKeyName("did:web:example.com#key-1");
    expect(name).toMatch(/^ks-[a-f0-9]{32}$/);
    expect(service.toKeyName("did:web:example.com#key-1")).toBe(name);
  });

  it("creates EC-HSM P-256 keys for ES256", async () => {
    const createKey = jest.fn().mockResolvedValue({
      id: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      keyType: "EC-HSM",
      keyOperations: ["sign", "verify"],
      properties: { version: "v1" },
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from("x-bytes"),
        y: Buffer.from("y-bytes"),
      },
    });
    const service = createService(baseConfig, {
      keyClient: { createKey },
    });

    const created = await service.createSigningKey("k1", "ES256");
    expect(createKey).toHaveBeenCalledWith("k1", "EC-HSM", {
      curve: "P-256",
      keyOps: ["sign", "verify"],
    });
    expect(created).toMatchObject({
      keyId: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      name: "k1",
      version: "v1",
      algorithm: "ES256",
      publicJwk: {
        kty: "EC",
        crv: "P-256",
        x: bytesToBase64Url(Buffer.from("x-bytes")),
        y: bytesToBase64Url(Buffer.from("y-bytes")),
      },
    });
  });

  it("creates RSA-HSM 4096 keys for PS256", async () => {
    const createKey = jest.fn().mockResolvedValue({
      id: "https://myhsm.managedhsm.azure.net/keys/k2/v1",
      keyType: "RSA-HSM",
      properties: { version: "v1" },
      key: {
        kty: "RSA",
        n: Buffer.from("n-bytes"),
        e: Buffer.from([1, 0, 1]),
      },
    });
    const service = createService(baseConfig, {
      keyClient: { createKey },
    });

    const created = await service.createSigningKey("k2", "PS256");
    expect(createKey).toHaveBeenCalledWith("k2", "RSA-HSM", {
      keySize: 4096,
      keyOps: ["sign", "verify"],
    });
    expect(created.algorithm).toBe("PS256");
    expect(created.publicJwk.kty).toBe("RSA");
  });

  it("signs a SHA-256 digest via cryptography factory", async () => {
    const sign = jest.fn().mockResolvedValue({
      result: new Uint8Array([1, 2, 3, 4]),
    });
    const cryptoFactory = jest.fn().mockReturnValue({ sign });
    const service = createService(baseConfig, {
      keyClient: {},
      credential: { kind: "test" },
      cryptoFactory,
    });

    const digest = createHash("sha256").update("hello").digest();
    const signature = await service.signDigest(
      "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      "ES256",
      digest
    );

    expect(cryptoFactory).toHaveBeenCalledWith(
      "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      { kind: "test" }
    );
    expect(sign).toHaveBeenCalledWith("ES256", digest);
    expect(signature).toEqual(new Uint8Array([1, 2, 3, 4]));
  });

  it("rejects digests that are not 32 bytes", async () => {
    const service = createService(baseConfig, {
      keyClient: {},
      credential: {},
      cryptoFactory: () => ({ sign: jest.fn() }),
    });
    await expect(
      service.signDigest("kid", "ES256", Buffer.from("short"))
    ).rejects.toThrow(KeyException);
  });

  it("hashes then signs for signMessage", async () => {
    const sign = jest.fn().mockResolvedValue({
      result: new Uint8Array([9]),
    });
    const service = createService(baseConfig, {
      keyClient: {},
      credential: {},
      cryptoFactory: () => ({ sign }),
    });

    await service.signMessage("kid", "ES256", "payload");
    expect(sign).toHaveBeenCalledWith(
      "ES256",
      createHash("sha256").update("payload").digest()
    );
  });

  it("soft-deletes keys via beginDeleteKey poller", async () => {
    const pollUntilDone = jest.fn().mockResolvedValue(undefined);
    const beginDeleteKey = jest.fn().mockResolvedValue({ pollUntilDone });
    const service = createService(baseConfig, {
      keyClient: { beginDeleteKey },
    });

    await service.deleteKey("k1");
    expect(beginDeleteKey).toHaveBeenCalledWith("k1");
    expect(pollUntilDone).toHaveBeenCalled();
  });

  it("fetches and serializes key attestation", async () => {
    const getKeyAttestation = jest.fn().mockResolvedValue({
      id: "https://myhsm.managedhsm.azure.net/keys/k1/v1",
      keyType: "EC-HSM",
      keyOperations: ["sign"],
      properties: {
        enabled: true,
        version: "v1",
        createdOn: new Date("2026-01-01T00:00:00.000Z"),
        updatedOn: new Date("2026-01-02T00:00:00.000Z"),
        attestation: {
          version: "1",
          certificatePemFile: Buffer.from("cert"),
          privateKeyAttestation: Buffer.from("priv"),
          publicKeyAttestation: Buffer.from("pub"),
        },
      },
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from("x"),
        y: Buffer.from("y"),
      },
    });
    const service = createService(baseConfig, {
      keyClient: { getKeyAttestation },
    });

    const evidence = await service.getKeyAttestation("k1", "v1");
    expect(getKeyAttestation).toHaveBeenCalledWith("k1", { version: "v1" });
    expect(evidence.attributes.attestation?.certificatePemFile).toBe(
      bytesToBase64Url(Buffer.from("cert"))
    );
  });

  it("exports Nest DI tokens for overrides", () => {
    expect(AZURE_MANAGED_HSM_CONFIG).toBeDefined();
    expect(AZURE_MANAGED_HSM_CREDENTIAL).toBeDefined();
    expect(AZURE_MANAGED_HSM_KEY_CLIENT).toBeDefined();
    expect(AZURE_MANAGED_HSM_CRYPTO_FACTORY).toBeDefined();
  });
});

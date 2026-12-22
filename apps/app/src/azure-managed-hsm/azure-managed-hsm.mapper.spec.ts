import { KeyException } from "../types/custom-exceptions";
import {
  azureKeyToPublicJwk,
  bytesToBase64Url,
  inferSignAlgorithm,
  serializeKeyAttestation,
} from "./azure-managed-hsm.mapper";

describe("azure-managed-hsm.mapper", () => {
  it("encodes bytes as base64url", () => {
    expect(bytesToBase64Url(Buffer.from("hi+/=world"))).toMatch(
      /^[A-Za-z0-9_-]+$/
    );
    expect(bytesToBase64Url(undefined)).toBeUndefined();
    expect(bytesToBase64Url("already")).toBe("already");
  });

  it("maps EC public JWK without private fields", () => {
    const jwk = azureKeyToPublicJwk({
      id: "kid",
      keyType: "EC-HSM",
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from("x"),
        y: Buffer.from("y"),
        d: Buffer.from("secret"),
      },
    } as any);
    expect(jwk).toEqual({
      kty: "EC",
      crv: "P-256",
      x: bytesToBase64Url(Buffer.from("x")),
      y: bytesToBase64Url(Buffer.from("y")),
    });
    expect(jwk).not.toHaveProperty("d");
  });

  it("infers ES256 only for P-256", () => {
    expect(
      inferSignAlgorithm({
        keyType: "EC-HSM",
        key: { kty: "EC", crv: "P-256" },
      } as any)
    ).toBe("ES256");
    expect(() =>
      inferSignAlgorithm({
        keyType: "EC-HSM",
        key: { kty: "EC", crv: "P-384" },
      } as any)
    ).toThrow(KeyException);
  });

  it("serializes attestation blobs as base64url", () => {
    const evidence = serializeKeyAttestation({
      id: "kid",
      keyType: "EC-HSM",
      keyOperations: ["sign"],
      properties: {
        enabled: true,
        version: "v1",
        createdOn: new Date("2026-01-01T00:00:00.000Z"),
        attestation: {
          version: "1",
          certificatePemFile: Buffer.from("cert"),
        },
      },
      key: { kty: "EC", crv: "P-256", x: Buffer.from("x"), y: Buffer.from("y") },
    } as any);

    expect(evidence.attributes.created).toBe("2026-01-01T00:00:00.000Z");
    expect(evidence.attributes.attestation?.certificatePemFile).toBe(
      bytesToBase64Url(Buffer.from("cert"))
    );
  });
});

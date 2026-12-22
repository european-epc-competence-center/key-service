import { generateKeyPairSync, sign } from "crypto";
import { KeyException } from "../types/custom-exceptions";
import {
  crc32c,
  derToP1363,
  pemToPublicJwk,
  serializeGoogleAttestation,
  versionFromGoogleKeyId,
} from "./google-cloud-hsm.mapper";

describe("google-cloud-hsm.mapper", () => {
  it("converts a P-256 PEM public key to JWK", () => {
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const jwk = pemToPublicJwk(pem);
    expect(jwk.kty).toBe("EC");
    expect(jwk.crv).toBe("P-256");
    expect(jwk.x).toBeTruthy();
    expect(jwk.y).toBeTruthy();
  });

  it("converts a DER ECDSA signature to 64-byte P1363", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const der = sign("sha256", Buffer.from("payload"), privateKey);
    const p1363 = derToP1363(der);
    expect(p1363.length).toBe(64);
  });

  it("rejects a truncated DER signature", () => {
    expect(() => derToP1363(Buffer.from([0x30, 0x06, 0x02]))).toThrow(
      KeyException
    );
  });

  it("reads the version from a Cloud KMS resource name", () => {
    expect(
      versionFromGoogleKeyId(
        "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/3"
      )
    ).toBe("3");
  });

  it("serializes Cloud HSM attestation into the shared evidence shape", () => {
    const evidence = serializeGoogleAttestation({
      keyId: "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
      publicJwk: { kty: "EC", crv: "P-256", x: "x", y: "y" },
      version: "1",
      attestation: {
        format: "CAVIUM_V2_COMPRESSED",
        content: Buffer.from("attest"),
        certChains: {
          caviumCerts: ["-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n"],
          googleCardCerts: [],
          googlePartitionCerts: [],
        },
      },
    });
    expect(evidence.attributes.attestation?.version).toBe(
      "CAVIUM_V2_COMPRESSED"
    );
    expect(evidence.attributes.attestation?.privateKeyAttestation).toBeTruthy();
    expect(evidence.attributes.attestation?.certificatePemFile).toBeTruthy();
  });

  it("computes a stable CRC32C", () => {
    expect(crc32c("123456789")).toBe(0xe3069283);
  });
});

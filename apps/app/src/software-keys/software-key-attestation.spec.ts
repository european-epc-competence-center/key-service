import * as crypto from "crypto";
import * as fs from "fs";
import { SecretService } from "../key-services/secret.service";
import { SOFTWARE_ATTESTATION_CERT_CN } from "./software-attestation-certificate";
import {
  SOFTWARE_KEY_ATTESTATION_VERSION,
  SoftwareKeyAttestationService,
  verifySoftwareAttestationBlob,
} from "./software-key-attestation";
import { SignatureType } from "../types/key-types.enum";
import { KeyException } from "../types/custom-exceptions";

// @ts-ignore
import * as Ed25519Multikey from "@digitalbazaar/ed25519-multikey";
// @ts-ignore
import * as EcdsaMultikey from "@digitalbazaar/ecdsa-multikey";
// @ts-ignore
import * as RsaMultikey from "@eecc/rsa-multikey";

jest.mock("fs");

const MOUNTED_SECRET = "vault-secret-key-that-is-at-least-32-characters-long";
const OTHER_SECRET = "another-vault-secret-key-that-is-at-least-32-chars";

describe("SoftwareKeyAttestationService", () => {
  let ed25519: { publicKeyMultibase: string; x: string };
  let es256: { publicKeyMultibase: string; x: string; y: string };
  let ps256: { publicKeyMultibase: string; n: string; e: string };

  beforeAll(async () => {
    const [ed, ec, rsa] = await Promise.all([
      Ed25519Multikey.generate(),
      EcdsaMultikey.generate({ curve: "P-256" }),
      RsaMultikey.generate(),
    ]);
    const edJwk = (await Ed25519Multikey.toJwk({
      keyPair: ed,
      secretKey: false,
    })) as { x: string };
    const ecJwk = (await EcdsaMultikey.toJwk({
      keyPair: ec,
      secretKey: false,
    })) as { x: string; y: string };
    const rsaJwk = (await RsaMultikey.toJwk({
      keyPair: rsa,
      secretKey: false,
    })) as { n: string; e: string };
    ed25519 = { publicKeyMultibase: ed.publicKeyMultibase, x: edJwk.x };
    es256 = {
      publicKeyMultibase: ec.publicKeyMultibase,
      x: ecJwk.x,
      y: ecJwk.y,
    };
    ps256 = {
      publicKeyMultibase: rsa.publicKeyMultibase,
      n: rsaJwk.n,
      e: rsaJwk.e,
    };
  });

  function serviceFor(secret: string): SoftwareKeyAttestationService {
    (fs.readFileSync as jest.Mock).mockReturnValue(secret);
    return new SoftwareKeyAttestationService(new SecretService());
  }

  function issuedAt(iso = "2026-06-01T00:00:00.000Z"): Date {
    return new Date(iso);
  }

  it("returns Azure-shaped evidence signed by a key derived from the mounted secret", async () => {
    const service = serviceFor(MOUNTED_SECRET);
    const created = new Date("2026-02-01T00:00:00.000Z");
    const evidence = await service.attest({
      kid: "did:web:example.com#key-1",
      signatureType: SignatureType.ED25519_2020,
      publicKeyMultibase: ed25519.publicKeyMultibase,
      created,
      version: "row-1",
      issuedAt: issuedAt(),
    });

    expect(evidence.key).toMatchObject({
      kid: "did:web:example.com#key-1",
      kty: "OKP",
      crv: "Ed25519",
      x: ed25519.x,
      keyOps: ["sign", "verify"],
    });
    expect(evidence.key).not.toHaveProperty("d");
    expect(evidence.attributes).toMatchObject({
      enabled: true,
      created: created.toISOString(),
      updated: "2026-06-01T00:00:00.000Z",
      version: "row-1",
    });

    const attestation = evidence.attributes.attestation;
    expect(attestation?.version).toBe(SOFTWARE_KEY_ATTESTATION_VERSION);
    expect(attestation?.certificatePemFile).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(attestation?.privateKeyAttestation).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(attestation?.publicKeyAttestation).toMatch(/^[A-Za-z0-9_-]+$/);

    const pem = Buffer.from(
      attestation!.certificatePemFile!,
      "base64url"
    ).toString("utf8");
    const certificate = new crypto.X509Certificate(pem);
    expect(certificate.subject).toContain(SOFTWARE_ATTESTATION_CERT_CN);
    expect(certificate.verify(certificate.publicKey)).toBe(true);
    expect(certificate.subject).not.toMatch(/Marvell|Microsoft/i);

    const privateStatement = verifySoftwareAttestationBlob(
      Buffer.from(attestation!.privateKeyAttestation!, "base64url"),
      pem
    );
    const publicStatement = verifySoftwareAttestationBlob(
      Buffer.from(attestation!.publicKeyAttestation!, "base64url"),
      pem
    );
    expect(privateStatement.purpose).toBe("private-key");
    expect(publicStatement.purpose).toBe("public-key");
    expect(privateStatement).toMatchObject({
      backend: "software",
      exportable: false,
      signatureType: SignatureType.ED25519_2020,
      publicKey: { kty: "OKP", crv: "Ed25519", x: ed25519.x },
    });
    expect(publicStatement.publicKey).toEqual(privateStatement.publicKey);
    expect(JSON.stringify(privateStatement)).not.toMatch(/"d"|secretKey|privateKeyMultibase/);
  });

  it("signs ES256 and PS256 public keys the same way", async () => {
    const service = serviceFor(MOUNTED_SECRET);
    const input = {
      kid: "did:web:example.com#key-1",
      created: new Date("2026-02-01T00:00:00.000Z"),
      version: "row-1",
      issuedAt: issuedAt(),
    };
    const ec = await service.attest({
      ...input,
      signatureType: SignatureType.ES256,
      publicKeyMultibase: es256.publicKeyMultibase,
    });
    const rsa = await service.attest({
      ...input,
      signatureType: SignatureType.PS256,
      publicKeyMultibase: ps256.publicKeyMultibase,
    });

    expect(ec.key).toMatchObject({ kty: "EC", crv: "P-256", x: es256.x, y: es256.y });
    expect(rsa.key).toMatchObject({ kty: "RSA", n: ps256.n, e: ps256.e });
    const pem = Buffer.from(
      ec.attributes.attestation!.certificatePemFile!,
      "base64url"
    ).toString("utf8");
    expect(rsa.attributes.attestation!.certificatePemFile).toBe(
      ec.attributes.attestation!.certificatePemFile
    );
    const rsaStatement = verifySoftwareAttestationBlob(
      Buffer.from(rsa.attributes.attestation!.publicKeyAttestation!, "base64url"),
      pem
    );
    expect(rsaStatement.publicKey).toMatchObject({ n: ps256.n, e: ps256.e });
  });

  it("uses one certificate for a mounted secret and a different one for another secret", async () => {
    const first = await serviceFor(MOUNTED_SECRET).attest({
      kid: "did:web:example.com#key-1",
      signatureType: SignatureType.ES256,
      publicKeyMultibase: es256.publicKeyMultibase,
      created: new Date("2026-02-01T00:00:00.000Z"),
      version: "row-1",
      issuedAt: issuedAt(),
    });
    const again = await serviceFor(MOUNTED_SECRET).attest({
      kid: "did:web:example.com#key-1",
      signatureType: SignatureType.ES256,
      publicKeyMultibase: es256.publicKeyMultibase,
      created: new Date("2026-02-01T00:00:00.000Z"),
      version: "row-1",
      issuedAt: issuedAt(),
    });
    const other = await serviceFor(OTHER_SECRET).attest({
      kid: "did:web:example.com#key-1",
      signatureType: SignatureType.ES256,
      publicKeyMultibase: es256.publicKeyMultibase,
      created: new Date("2026-02-01T00:00:00.000Z"),
      version: "row-1",
      issuedAt: issuedAt(),
    });

    expect(again.attributes.attestation).toEqual(first.attributes.attestation);
    expect(other.attributes.attestation!.certificatePemFile).not.toBe(
      first.attributes.attestation!.certificatePemFile
    );
    const otherPem = Buffer.from(
      other.attributes.attestation!.certificatePemFile!,
      "base64url"
    ).toString("utf8");
    expect(() =>
      verifySoftwareAttestationBlob(
        Buffer.from(first.attributes.attestation!.publicKeyAttestation!, "base64url"),
        otherPem
      )
    ).toThrow(KeyException);
  });

  it("rejects a tampered attestation blob", async () => {
    const evidence = await serviceFor(MOUNTED_SECRET).attest({
      kid: "did:web:example.com#key-1",
      signatureType: SignatureType.ED25519_2020,
      publicKeyMultibase: ed25519.publicKeyMultibase,
      created: new Date("2026-02-01T00:00:00.000Z"),
      version: "row-1",
      issuedAt: issuedAt(),
    });
    const pem = Buffer.from(
      evidence.attributes.attestation!.certificatePemFile!,
      "base64url"
    ).toString("utf8");
    const blob = Buffer.from(
      evidence.attributes.attestation!.publicKeyAttestation!,
      "base64url"
    );
    blob[0] ^= 0xff;
    expect(() => verifySoftwareAttestationBlob(blob, pem)).toThrow(KeyException);
  });
});

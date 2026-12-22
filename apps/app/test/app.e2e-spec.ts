import { Test, TestingModule } from "@nestjs/testing";
import { INestApplication } from "@nestjs/common";
import request from "supertest";
import { AppModule } from "./../src/app.module";
import { configureApp } from "./../src/configure-app";

describe("AppController (e2e)", () => {
  let app: INestApplication;

  beforeEach(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication({ bodyParser: false });
    configureApp(app);
    await app.init();
  });

  afterEach(async () => {
    await app.close();
  });

  it("GET /health", () => {
    return request(app.getHttpServer()).get("/health").expect(200);
  });

  it("sets security headers and hides the Express fingerprint", async () => {
    const response = await request(app.getHttpServer()).get("/health").expect(200);
    expect(response.headers["x-content-type-options"]).toBe("nosniff");
    expect(response.headers["x-frame-options"]).toBe("DENY");
    expect(response.headers["x-powered-by"]).toBeUndefined();
    expect(response.headers["content-security-policy"]).toContain("default-src 'none'");
  });

  it("POST /export then POST /import stores the key under new secrets", async () => {
    const secrets = ["e2e-export-secret"];
    const importedSecrets = ["e2e-import-secret"];
    const passphrase = "e2e-export-passphrase";
    const identifier = `e2e-export-${Date.now()}`;
    const importedId = `${identifier}-copy`;

    const generated = await request(app.getHttpServer())
      .post("/generate")
      .send({
        secrets,
        identifier,
        signatureType: "Ed25519",
        keyType: "Multikey",
      })
      .expect(201);

    const exported = await request(app.getHttpServer())
      .post("/export")
      .send({
        secrets,
        identifier: generated.body.verificationMethod.id,
        passphrase,
      })
      .expect(201);

    expect(exported.body.exportedKey).toEqual(expect.any(String));
    expect(generated.body.signatureType).toBe("Ed25519");
    expect(generated.body.keyType).toBe("Multikey");
    expect(exported.body.exportedKey).not.toContain(
      generated.body.verificationMethod.publicKeyMultibase
    );

    const imported = await request(app.getHttpServer())
      .post("/import")
      .send({
        secrets: importedSecrets,
        passphrase,
        exportedKey: exported.body.exportedKey,
        identifier: importedId,
      })
      .expect(201);

    expect(imported.body.verificationMethod.publicKeyMultibase).toBe(
      generated.body.verificationMethod.publicKeyMultibase
    );
    expect(imported.body.verificationMethod.id).toBe(importedId);
    expect(imported.body.signatureType).toBe("Ed25519");
    expect(imported.body.keyType).toBe("Multikey");

    const signed = await request(app.getHttpServer())
      .post("/sign/raw")
      .send({
        secrets: importedSecrets,
        identifier: importedId,
        data: Buffer.from("hello").toString("base64"),
      })
      .expect(201);

    expect(signed.body.signature).toEqual(expect.any(String));

    await request(app.getHttpServer())
      .post("/delete")
      .send({ secrets, identifier: generated.body.verificationMethod.id })
      .expect(201);
    await request(app.getHttpServer())
      .post("/delete")
      .send({ secrets: importedSecrets, identifier: importedId })
      .expect(201);
  });
});

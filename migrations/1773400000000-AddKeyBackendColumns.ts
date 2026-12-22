import { MigrationInterface, QueryRunner } from "typeorm";

export class AddKeyBackendColumns1773400000000 implements MigrationInterface {
  name = "AddKeyBackendColumns1773400000000";

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
      ALTER TABLE "keys"
        ADD COLUMN "backend" character varying(50) NOT NULL DEFAULT 'software',
        ADD COLUMN "azureKeyId" text,
        ADD COLUMN "azureKeyName" character varying(255),
        ADD COLUMN "authProof" text,
        ADD COLUMN "attestation" text,
        ADD COLUMN "attestationFetchedAt" TIMESTAMP
    `);

    await queryRunner.query(`
      ALTER TABLE "keys"
        ALTER COLUMN "encryptedPrivateKey" DROP NOT NULL
    `);

    await queryRunner.query(`
      CREATE INDEX "IDX_keys_backend" ON "keys" ("backend")
    `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`DROP INDEX "IDX_keys_backend"`);
    await queryRunner.query(`
      ALTER TABLE "keys"
        DROP COLUMN "attestationFetchedAt",
        DROP COLUMN "attestation",
        DROP COLUMN "authProof",
        DROP COLUMN "azureKeyName",
        DROP COLUMN "azureKeyId",
        DROP COLUMN "backend"
    `);
    await queryRunner.query(`
      ALTER TABLE "keys"
        ALTER COLUMN "encryptedPrivateKey" SET NOT NULL
    `);
  }
}

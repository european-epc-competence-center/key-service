import { MigrationInterface, QueryRunner } from "typeorm";

export class AddGoogleCloudHsmColumns1773500000000
  implements MigrationInterface
{
  name = "AddGoogleCloudHsmColumns1773500000000";

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
      ALTER TABLE "keys"
        ADD COLUMN "googleKeyId" text,
        ADD COLUMN "googleKeyName" character varying(63)
    `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
      ALTER TABLE "keys"
        DROP COLUMN "googleKeyName",
        DROP COLUMN "googleKeyId"
    `);
  }
}

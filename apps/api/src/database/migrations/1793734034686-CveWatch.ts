import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Vigilancia de CVEs nuevos (issue #5): avisos tempranos sin confirmar (aparte de `findings`, que
 * un escaneo cerraría) y hasta dónde se leyó cada carpeta de OSV.
 */
export class CveWatch1793734034686 implements MigrationInterface {
  name = 'CveWatch1793734034686';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            CREATE TABLE "early_warnings" (
                "id" uuid NOT NULL DEFAULT gen_random_uuid(),
                "asset_id" uuid NOT NULL,
                "vulnerability_id" character varying(128) NOT NULL,
                "advisory_id" character varying(128) NOT NULL,
                "osv_ecosystem" character varying(64) NOT NULL,
                "package_name" character varying(255) NOT NULL,
                "installed_version" character varying(255) NOT NULL,
                "fixed_version" character varying(255),
                "severity" "public"."finding_severity",
                "summary" character varying(500),
                "state" character varying(16) NOT NULL DEFAULT 'open',
                "resolution" character varying(200),
                "detected_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
                "resolved_at" TIMESTAMP WITH TIME ZONE,
                "alerted_at" TIMESTAMP WITH TIME ZONE,
                CONSTRAINT "UQ_early_warnings_asset_cve_package" UNIQUE ("asset_id", "vulnerability_id", "package_name"),
                CONSTRAINT "PK_c890973d17b5227f15d91ff8237" PRIMARY KEY ("id")
            )
        `);
    await queryRunner.query(`
            CREATE INDEX "IDX_early_warnings_vulnerability" ON "early_warnings" ("vulnerability_id")
        `);
    await queryRunner.query(`
            CREATE INDEX "IDX_early_warnings_state" ON "early_warnings" ("state")
        `);
    await queryRunner.query(`
            CREATE TABLE "cve_watch_feeds" (
                "ecosystem" character varying(32) NOT NULL,
                "cursor" TIMESTAMP WITH TIME ZONE,
                "checked_at" TIMESTAMP WITH TIME ZONE,
                "last_error" character varying(500),
                "last_error_at" TIMESTAMP WITH TIME ZONE,
                CONSTRAINT "PK_b582408737ae2cb50a6a11c97d6" PRIMARY KEY ("ecosystem")
            )
        `);
    await queryRunner.query(`
            ALTER TABLE "early_warnings"
            ADD CONSTRAINT "FK_2dc9397879a2dd84429932daf2d" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE NO ACTION
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "early_warnings" DROP CONSTRAINT "FK_2dc9397879a2dd84429932daf2d"
        `);
    await queryRunner.query(`
            DROP TABLE "cve_watch_feeds"
        `);
    await queryRunner.query(`
            DROP INDEX "public"."IDX_early_warnings_state"
        `);
    await queryRunner.query(`
            DROP INDEX "public"."IDX_early_warnings_vulnerability"
        `);
    await queryRunner.query(`
            DROP TABLE "early_warnings"
        `);
  }
}

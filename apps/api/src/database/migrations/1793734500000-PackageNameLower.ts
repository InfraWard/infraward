import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * «¿Estoy afectado?» y la vigilancia de CVEs buscan por `lower(name)` y `lower(src_name)`: el
 * índice sobre `src_name` tal cual no se usaba. Índices de expresión en su lugar (en la entidad,
 * `synchronize: false`). Y en `cve_watch_feeds`, ETag y Last-Modified del `modified_id.csv` para
 * pedirlo condicional (issue #5).
 */
export class PackageNameLower1793734500000 implements MigrationInterface {
  name = 'PackageNameLower1793734500000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `DROP INDEX IF EXISTS "public"."IDX_packages_src_name"`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_packages_src_name_lower" ON "packages" (lower("src_name"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_packages_name_lower" ON "packages" (lower("name"))`,
    );
    await queryRunner.query(
      `ALTER TABLE "cve_watch_feeds" ADD "etag" character varying(512)`,
    );
    await queryRunner.query(
      `ALTER TABLE "cve_watch_feeds" ADD "last_modified" character varying(64)`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "cve_watch_feeds" DROP COLUMN "last_modified"`,
    );
    await queryRunner.query(`ALTER TABLE "cve_watch_feeds" DROP COLUMN "etag"`);
    await queryRunner.query(`DROP INDEX "public"."IDX_packages_name_lower"`);
    await queryRunner.query(
      `DROP INDEX "public"."IDX_packages_src_name_lower"`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_packages_src_name" ON "packages" ("src_name")`,
    );
  }
}

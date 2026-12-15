import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Paquete de origen de cada paquete (issue #5, «¿estoy afectado?» y avisos tempranos): los avisos
 * de las distros se publican por él. Los SBOMs anteriores quedan con `packages_schema` 1 y la
 * re-evaluación los rellena desde su contenido.
 */
export class PackageSources1793580000000 implements MigrationInterface {
  name = 'PackageSources1793580000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "packages"
            ADD "src_name" character varying(255)
        `);
    await queryRunner.query(`
            ALTER TABLE "packages"
            ADD "src_version" character varying(255)
        `);
    await queryRunner.query(`
            CREATE INDEX "IDX_packages_src_name" ON "packages" ("src_name")
        `);
    await queryRunner.query(`
            ALTER TABLE "sboms"
            ADD "packages_schema" smallint NOT NULL DEFAULT '1'
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "sboms" DROP COLUMN "packages_schema"
        `);
    await queryRunner.query(`
            DROP INDEX "public"."IDX_packages_src_name"
        `);
    await queryRunner.query(`
            ALTER TABLE "packages" DROP COLUMN "src_version"
        `);
    await queryRunner.query(`
            ALTER TABLE "packages" DROP COLUMN "src_name"
        `);
  }
}

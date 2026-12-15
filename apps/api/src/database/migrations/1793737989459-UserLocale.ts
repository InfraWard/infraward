import type { MigrationInterface, QueryRunner } from 'typeorm';

/** Idioma de la interfaz de cada usuario (issue #6); null = el del navegador. */
export class UserLocale1793737989459 implements MigrationInterface {
  name = 'UserLocale1793737989459';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "users"
            ADD "locale" character varying(8)
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "users" DROP COLUMN "locale"
        `);
  }
}

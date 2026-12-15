import type { MigrationInterface, QueryRunner } from 'typeorm';

/** Texto de las notificaciones como clave y parámetros, para escribirlo en cada idioma (issue #6). */
export class NotificationText1793740000000 implements MigrationInterface {
  name = 'NotificationText1793740000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "notifications"
            ADD "text" jsonb
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "notifications" DROP COLUMN "text"
        `);
  }
}

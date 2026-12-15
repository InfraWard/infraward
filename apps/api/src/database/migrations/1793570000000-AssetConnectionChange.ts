import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Cambiar la dirección de un servidor (issue #9): la dirección anterior y la sugerida cuando deja
 * de responder (Proxmox o DNS; nunca se aplica sola).
 */
export class AssetConnectionChange1793570000000 implements MigrationInterface {
  name = 'AssetConnectionChange1793570000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "assets"
            ADD "previous_connection" jsonb
        `);
    await queryRunner.query(`
            ALTER TABLE "assets"
            ADD "connection_suggestion" jsonb
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "assets" DROP COLUMN "connection_suggestion"
        `);
    await queryRunner.query(`
            ALTER TABLE "assets" DROP COLUMN "previous_connection"
        `);
  }
}

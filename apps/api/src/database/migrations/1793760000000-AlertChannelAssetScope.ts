import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Filtro por asset de los canales de alertas (DESIGN §10): assets elegidos (con lo que contienen)
 * y un filtro con la sintaxis de búsqueda del inventario. Los canales que ya existen se quedan
 * sin ninguno de los dos (null): siguen recibiendo las notificaciones de todos los assets.
 */
export class AlertChannelAssetScope1793760000000 implements MigrationInterface {
  name = 'AlertChannelAssetScope1793760000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "alert_channels"
            ADD "asset_ids" uuid array
        `);
    await queryRunner.query(`
            ALTER TABLE "alert_channels"
            ADD "asset_query" character varying(500)
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "alert_channels" DROP COLUMN "asset_query"
        `);
    await queryRunner.query(`
            ALTER TABLE "alert_channels" DROP COLUMN "asset_ids"
        `);
  }
}

import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Índices para las búsquedas y la ficha de CVE (rendimiento; sin cambios de datos):
 * - `upper(vulnerability_id)` con `text_pattern_ops`: la ficha de CVE, los filtros por CVE y la
 *   aceptación de riesgo comparan `upper(f.vulnerability_id) = …` (los GHSA llevan minúsculas) y
 *   la búsqueda por prefijo usa `LIKE 'CVE-2024%'`; el índice sobre la columna tal cual no servía
 *   y cada consulta recorría `findings` entero.
 * - `findings(package_name)`: cuántos CVE tiene cada paquete en la búsqueda global (una consulta
 *   por nombre que recorría `findings` entero).
 * - Trigramas (`pg_trgm`, GIN) en `packages.name` y `findings.package_name` para `ILIKE '%…%'`.
 *   La extensión es de confianza desde PostgreSQL 13 (la crea el dueño de la base de datos); si el
 *   usuario de la aplicación no puede crearla, se sigue sin esos dos índices (las búsquedas
 *   funcionan igual, solo más lentas) y se avisa en el log de PostgreSQL.
 */
export class SearchIndexes1793750000000 implements MigrationInterface {
  name = 'SearchIndexes1793750000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            CREATE INDEX "IDX_findings_vulnerability_id_upper" ON "findings" (upper("vulnerability_id") text_pattern_ops)
        `);
    await queryRunner.query(`
            CREATE INDEX "IDX_findings_package_name" ON "findings" ("package_name")
        `);
    await queryRunner.query(`
            DO $$
            BEGIN
              BEGIN
                CREATE EXTENSION IF NOT EXISTS pg_trgm;
              EXCEPTION WHEN insufficient_privilege OR feature_not_supported OR undefined_file THEN
                RAISE WARNING 'InfraWard: sin la extensión pg_trgm (%): las búsquedas de paquetes no tendrán índice de trigramas', SQLERRM;
              END;
              IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
                CREATE INDEX "IDX_packages_name_trgm" ON "packages" USING GIN ("name" gin_trgm_ops);
                CREATE INDEX "IDX_findings_package_name_trgm" ON "findings" USING GIN ("package_name" gin_trgm_ops);
              END IF;
            END
            $$
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    // La extensión pg_trgm se queda: puede usarla algo más de la base de datos.
    await queryRunner.query(`DROP INDEX IF EXISTS "public"."IDX_findings_package_name_trgm"`);
    await queryRunner.query(`DROP INDEX IF EXISTS "public"."IDX_packages_name_trgm"`);
    await queryRunner.query(`DROP INDEX "public"."IDX_findings_package_name"`);
    await queryRunner.query(`DROP INDEX "public"."IDX_findings_vulnerability_id_upper"`);
  }
}

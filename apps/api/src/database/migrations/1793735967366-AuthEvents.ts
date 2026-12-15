import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Avisos de accesos (issue #11, fase 1): eventos leídos del log de autenticación de cada servidor,
 * redes desde las que se entra, huellas de authorized_keys, cursor de lectura por asset y el campo
 * `auth_alerts` de la política (en la global, null = activado).
 */
export class AuthEvents1793735967366 implements MigrationInterface {
  name = 'AuthEvents1793735967366';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            CREATE TYPE "public"."auth_event_kind" AS ENUM(
                'ssh_ok',
                'ssh_fail',
                'ssh_invalid_user',
                'sudo_ok',
                'sudo_fail',
                'su_ok',
                'su_fail'
            )
        `);
    await queryRunner.query(`
            CREATE TABLE "auth_events" (
                "id" uuid NOT NULL DEFAULT gen_random_uuid(),
                "asset_id" uuid NOT NULL,
                "at" TIMESTAMP WITH TIME ZONE NOT NULL,
                "kind" "public"."auth_event_kind" NOT NULL,
                "user_name" character varying(64),
                "source_ip" inet,
                "method" character varying(64),
                CONSTRAINT "PK_ab929cc6084ffb3fd795bd983c0" PRIMARY KEY ("id")
            )
        `);
    await queryRunner.query(`
            CREATE INDEX "IDX_auth_events_at" ON "auth_events" ("at")
        `);
    // La pestaña «Accesos» lista los de un asset, de más recientes a menos.
    await queryRunner.query(`
            CREATE INDEX "IDX_auth_events_asset_at" ON "auth_events" ("asset_id", "at" DESC)
        `);
    await queryRunner.query(`
            CREATE TABLE "auth_known_sources" (
                "asset_id" uuid NOT NULL,
                "network" cidr NOT NULL,
                "users" text array NOT NULL DEFAULT '{}',
                "first_seen" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
                "last_seen" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
                CONSTRAINT "PK_5d1314c5cae4ce115723fb5f6ff" PRIMARY KEY ("asset_id", "network")
            )
        `);
    await queryRunner.query(`
            CREATE TABLE "auth_key_fingerprints" (
                "asset_id" uuid NOT NULL,
                "user_name" character varying(64) NOT NULL,
                "fingerprint" character varying(64) NOT NULL,
                "first_seen" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
                CONSTRAINT "PK_ec4df0bf37183ba15919cf5ca2a" PRIMARY KEY ("asset_id", "user_name", "fingerprint")
            )
        `);
    await queryRunner.query(`
            ALTER TABLE "assets"
            ADD "auth_log_cursor" TIMESTAMP WITH TIME ZONE
        `);
    await queryRunner.query(`
            ALTER TABLE "inventory_policies"
            ADD "auth_alerts" boolean
        `);
    await queryRunner.query(`
            ALTER TABLE "auth_events"
            ADD CONSTRAINT "FK_4c0923cacc0f3754a50a5e29ba2" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE NO ACTION
        `);
    await queryRunner.query(`
            ALTER TABLE "auth_known_sources"
            ADD CONSTRAINT "FK_99e1eecca1a4284aea5b7416c5b" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE NO ACTION
        `);
    await queryRunner.query(`
            ALTER TABLE "auth_key_fingerprints"
            ADD CONSTRAINT "FK_fb50e2d5c711ac3d6b0971ad168" FOREIGN KEY ("asset_id") REFERENCES "assets"("id") ON DELETE CASCADE ON UPDATE NO ACTION
        `);
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`
            ALTER TABLE "auth_key_fingerprints" DROP CONSTRAINT "FK_fb50e2d5c711ac3d6b0971ad168"
        `);
    await queryRunner.query(`
            ALTER TABLE "auth_known_sources" DROP CONSTRAINT "FK_99e1eecca1a4284aea5b7416c5b"
        `);
    await queryRunner.query(`
            ALTER TABLE "auth_events" DROP CONSTRAINT "FK_4c0923cacc0f3754a50a5e29ba2"
        `);
    await queryRunner.query(`
            ALTER TABLE "inventory_policies" DROP COLUMN "auth_alerts"
        `);
    await queryRunner.query(`
            ALTER TABLE "assets" DROP COLUMN "auth_log_cursor"
        `);
    await queryRunner.query(`
            DROP TABLE "auth_key_fingerprints"
        `);
    await queryRunner.query(`
            DROP TABLE "auth_known_sources"
        `);
    await queryRunner.query(`
            DROP INDEX "public"."IDX_auth_events_asset_at"
        `);
    await queryRunner.query(`
            DROP INDEX "public"."IDX_auth_events_at"
        `);
    await queryRunner.query(`
            DROP TABLE "auth_events"
        `);
    await queryRunner.query(`
            DROP TYPE "public"."auth_event_kind"
        `);
  }
}

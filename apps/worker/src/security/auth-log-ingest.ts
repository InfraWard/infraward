import {
  andMore,
  renderUiMessage,
  uiMessage,
} from '@infraward/shared-types';
import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectDataSource } from '@nestjs/typeorm';
import { sourceIpOf, type ParsedAuthEvent, type ParsedAuthLog } from '@infraward/connectors';
import { authAlertSettings, Notification } from '@infraward/domain';
import type { AuthKeyFingerprint } from '@infraward/shared-types';
import { DataSource, type EntityManager } from 'typeorm';
import type { EnvironmentVariables } from '../config/env.validation.js';
import { evaluateAuthRules, isOwnAccess, networkOf, normalizeIp } from './auth-rules.js';

/** Avisos que caben en el texto de la notificación (el resto, «y N más»). */
const MESSAGE_ALERTS = 4;

/**
 * Margen del cursor: la siguiente lectura empieza este tiempo antes de lo último visto, por si
 * el reloj del servidor va por detrás del del worker o llegan líneas con la misma fecha. Lo leído
 * dos veces se descarta comparándolo con lo ya guardado.
 */
export const AUTH_LOG_OVERLAP_MS = 10 * 60_000;

/** Clave de un evento para no guardarlo dos veces (las fechas del log van al segundo). */
function eventKey(e: { at: Date; kind: string; user: string | null; sourceIp: string | null; method: string | null }): string {
  return [e.at.toISOString(), e.kind, e.user ?? '', e.sourceIp ?? '', e.method ?? ''].join('\0');
}

/**
 * Siguiente cursor, **con el reloj del servidor** (el log y `journalctl --since` usan el suyo; si
 * el del worker va adelantado, un cursor con su hora se saltaría eventos): la hora del servidor al
 * leer menos el margen; sin ella (script antiguo), lo último visto o el inicio de la lectura menos
 * el margen. Nunca hacia atrás.
 */
export function nextAuthLogCursor(
  cursor: Date | null,
  log: Pick<ParsedAuthLog, 'events' | 'serverNow'>,
  readAt: Date,
): Date {
  let candidate: number;
  if (log.serverNow) candidate = log.serverNow.getTime() - AUTH_LOG_OVERLAP_MS;
  else {
    const latest = log.events.reduce<number>((max, e) => Math.max(max, e.at.getTime()), -Infinity);
    candidate = Math.min(Math.max(latest, readAt.getTime() - AUTH_LOG_OVERLAP_MS), readAt.getTime());
  }
  return new Date(Math.max(candidate, cursor?.getTime() ?? -Infinity));
}

export interface AuthLogIngestResult {
  events: number;
  alerts: number;
}

/**
 * Guarda lo que el ayudante leyó del log de autenticación de un asset (issue #11, DESIGN §19):
 * los eventos posteriores a su cursor, las redes desde las que se entra y las huellas de
 * `authorized_keys`, y avisa con una notificación `auth_alert` por recolección (sale también por
 * los canales de alertas). Todo en una transacción con el asset bloqueado.
 */
@Injectable()
export class AuthLogIngest {
  private readonly logger = new Logger(AuthLogIngest.name);
  private readonly retentionDays: number;

  private readonly configuredSources: string[];
  constructor(
    config: ConfigService<EnvironmentVariables, true>,
    @InjectDataSource() private readonly db: DataSource,
  ) {
    this.retentionDays = config.get('AUTH_EVENTS_RETENTION_DAYS', { infer: true });
    this.configuredSources = (config.get('AUTH_OWN_SOURCES', { infer: true }) ?? '')
      .split(',')
      .map((ip) => sourceIpOf(ip.trim()))
      .filter((ip): ip is string => ip !== null)
      .map(normalizeIp);
  }

  /**
   * `readAt`: cuándo se empezó a leer (cursor de reserva sin la hora del servidor).
   * `seenFrom`: IP desde la que el servidor ve al worker en esta recolección; con las de
   * `AUTH_OWN_SOURCES`, son las IPs de InfraWard.
   */
  async ingest(
    assetId: string,
    log: ParsedAuthLog,
    readAt: Date,
    seenFrom: Iterable<string> = [],
  ): Promise<AuthLogIngestResult> {
    const ownSources = new Set([...this.configuredSources, ...[...seenFrom].map(normalizeIp)]);
    return this.db.transaction(async (m) => {
      const [asset]: { name: string; auth_log_cursor: Date | null }[] = await m.query(
        `SELECT name, auth_log_cursor FROM assets WHERE id = $1 FOR UPDATE`,
        [assetId],
      );
      if (!asset) return { events: 0, alerts: 0 };
      const cursor = asset.auth_log_cursor;
      const oldest = Date.now() - this.retentionDays * 86_400_000;
      // Lo ya guardado desde el cursor (la lectura se solapa con la anterior): no se repite.
      const stored: { at: Date; kind: string; user: string | null; source_ip: string | null; method: string | null }[] =
        cursor
          ? await m.query(
              `SELECT at, kind::text AS kind, user_name AS "user", host(source_ip) AS source_ip, method
                 FROM auth_events WHERE asset_id = $1 AND at >= $2`,
              [assetId, cursor],
            )
          : [];
      const seen = new Map<string, number>();
      for (const r of stored) {
        const k = eventKey({ ...r, sourceIp: r.source_ip });
        seen.set(k, (seen.get(k) ?? 0) + 1);
      }
      // Sin journal, el final del fichero repite lo ya leído: solo desde el cursor y sin repetir.
      const events = log.events
        .map((e) => ({ ...e, sourceIp: sourceIpOf(e.sourceIp) }))
        .filter((e) => (!cursor || e.at >= cursor) && e.at.getTime() >= oldest)
        .filter((e) => {
          const k = eventKey(e);
          const n = seen.get(k) ?? 0;
          if (n === 0) return true;
          seen.set(k, n - 1);
          return false;
        })
        .sort((a, b) => a.at.getTime() - b.at.getTime());

      const [networks, sudoUsers, keys, settings] = await Promise.all([
        m.query(`SELECT network::text AS network FROM auth_known_sources WHERE asset_id = $1`, [
          assetId,
        ]) as Promise<{ network: string }[]>,
        m.query(
          `SELECT DISTINCT user_name FROM auth_events
            WHERE asset_id = $1 AND kind = 'sudo_ok' AND user_name IS NOT NULL`,
          [assetId],
        ) as Promise<{ user_name: string }[]>,
        m.query(
          `SELECT user_name AS "user", fingerprint FROM auth_key_fingerprints WHERE asset_id = $1`,
          [assetId],
        ) as Promise<AuthKeyFingerprint[]>,
        authAlertSettings(m),
      ]);
      const alerts = evaluateAuthRules({
        events,
        knownNetworks: new Set(networks.map((n) => n.network)),
        knownSudoUsers: new Set(sudoUsers.map((u) => u.user_name)),
        previousKeys: keys,
        currentKeys: log.keys,
        settings,
        firstRead: cursor === null,
        ownSources,
      });

      if (events.length)
        await m.query(
          `INSERT INTO auth_events (asset_id, at, kind, user_name, source_ip, method)
           SELECT $1, x.at, x.kind::auth_event_kind, x."user", x.ip::inet, x.method
             FROM jsonb_to_recordset($2::jsonb)
               AS x(at timestamptz, kind text, "user" text, ip text, method text)`,
          [
            assetId,
            JSON.stringify(
              events.map((e) => ({
                at: e.at.toISOString(),
                kind: e.kind,
                user: e.user,
                ip: e.sourceIp,
                method: e.method,
              })),
            ),
          ],
        );
      await this.learnSources(m, assetId, events, ownSources);
      // Las que ya no están se van; las que siguen conservan cuándo se vieron por primera vez.
      const current = JSON.stringify(log.keys);
      await m.query(
        `DELETE FROM auth_key_fingerprints k
          WHERE k.asset_id = $1
            AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset($2::jsonb) AS x("user" text, fingerprint text)
                             WHERE x."user" = k.user_name AND x.fingerprint = k.fingerprint)`,
        [assetId, current],
      );
      await m.query(
        `INSERT INTO auth_key_fingerprints (asset_id, user_name, fingerprint)
         SELECT $1, x."user", x.fingerprint
           FROM jsonb_to_recordset($2::jsonb) AS x("user" text, fingerprint text)
         ON CONFLICT DO NOTHING`,
        [assetId, current],
      );
      const next = nextAuthLogCursor(cursor, log, readAt);
      await m.query(`UPDATE assets SET auth_log_cursor = $2 WHERE id = $1`, [assetId, next]);

      if (alerts.length) {
        const text = uiMessage('messages.auth_alert', {
          asset: asset.name,
          alerts: alerts.slice(0, MESSAGE_ALERTS).map((a) => a.text),
          more: andMore(alerts.length, MESSAGE_ALERTS),
        });
        await m.insert(Notification, {
          kind: 'auth_alert',
          assetId,
          assetName: asset.name,
          message: renderUiMessage(text),
          text,
          items: [],
          total: alerts.length,
        });
        this.logger.log(`Access events of ${asset.name}: ${alerts.length} alert(s)`);
      }
      return { events: events.length, alerts: alerts.length };
    });
  }

  /** Redes desde las que se entró por SSH (sin los accesos propios de InfraWard). */
  private async learnSources(
    m: EntityManager,
    assetId: string,
    events: readonly ParsedAuthEvent[],
    ownSources: ReadonlySet<string>,
  ): Promise<void> {
    const byNetwork = new Map<string, { users: Set<string>; first: Date; last: Date }>();
    for (const e of events) {
      if (e.kind !== 'ssh_ok' || isOwnAccess(e, ownSources)) continue;
      const network = networkOf(e.sourceIp);
      if (!network) continue;
      const entry = byNetwork.get(network) ?? { users: new Set(), first: e.at, last: e.at };
      if (e.user) entry.users.add(e.user);
      entry.last = e.at;
      byNetwork.set(network, entry);
    }
    for (const [network, entry] of byNetwork)
      await m.query(
        `INSERT INTO auth_known_sources (asset_id, network, users, first_seen, last_seen)
         VALUES ($1, $2::cidr, $3, $4, $5)
         ON CONFLICT (asset_id, network) DO UPDATE SET
           users = ARRAY(SELECT DISTINCT unnest(auth_known_sources.users || EXCLUDED.users)),
           last_seen = GREATEST(auth_known_sources.last_seen, EXCLUDED.last_seen)`,
        [assetId, network, [...entry.users], entry.first, entry.last],
      );
  }

  /** Retención: borra los eventos de más de `AUTH_EVENTS_RETENTION_DAYS`. */
  async prune(): Promise<number> {
    try {
      const [, deleted]: [unknown, number] = await this.db.query(
        `DELETE FROM auth_events WHERE at < now() - make_interval(days => $1)`,
        [this.retentionDays],
      );
      if (deleted) this.logger.log(`Access events: ${deleted} expired event(s) deleted`);
      return deleted;
    } catch (error) {
      this.logger.warn(`Could not prune the access events: ${(error as Error).name}`);
      return 0;
    }
  }
}

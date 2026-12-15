import { apiError } from '../common/api-error.js';
import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import {
  AppSetting,
  AUTH_ALERTS_KEY,
  authAlertSettings,
  normalizeAuthAlerts,
} from '@infraward/domain';
import type {
  AuthAlertSettings,
  AuthEventKind,
  AuthEventPage,
  AuthOverview,
} from '@infraward/shared-types';
import { DataSource } from 'typeorm';
import type { AuditActor } from '../audit/audit-context.decorator.js';
import { AuditService } from '../audit/audit.service.js';
import type { AuthEventQueryDto } from './auth-events.dto.js';

/**
 * Accesos de cada servidor (issue #11, DESIGN §19): los lee y los guarda el worker en cada
 * recolección; aquí se consultan (son datos personales: `assets.operate`) y se ajustan las reglas.
 */
@Injectable()
export class AuthEventsService {
  constructor(
    @InjectDataSource() private readonly db: DataSource,
    private readonly audit: AuditService,
  ) {}

  async list(assetId: string, query: AuthEventQueryDto): Promise<AuthEventPage> {
    await this.assertAsset(assetId);
    const params: unknown[] = [assetId];
    let where = 'asset_id = $1';
    if (query.kind) {
      params.push(query.kind);
      where += ` AND kind = $2`;
    }
    const [rows, [{ total }]]: [
      {
        id: string;
        at: Date;
        kind: AuthEventKind;
        user_name: string | null;
        source_ip: string | null;
        method: string | null;
      }[],
      { total: number }[],
    ] = await Promise.all([
      this.db.query(
        `SELECT id, at, kind, user_name, host(source_ip) AS source_ip, method FROM auth_events
          WHERE ${where} ORDER BY at DESC, id
          LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
        [...params, query.limit ?? 100, query.offset ?? 0],
      ),
      this.db.query(`SELECT count(*)::int AS total FROM auth_events WHERE ${where}`, params),
    ]);
    return {
      items: rows.map((r) => ({
        id: r.id,
        assetId,
        at: r.at.toISOString(),
        kind: r.kind,
        user: r.user_name,
        sourceIp: r.source_ip,
        method: r.method,
      })),
      total,
    };
  }

  async overview(assetId: string): Promise<AuthOverview> {
    const [asset]: { auth_log_cursor: Date | null }[] = await this.db.query(
      'SELECT auth_log_cursor FROM assets WHERE id = $1',
      [assetId],
    );
    if (!asset) throw new NotFoundException(apiError('asset.not_found', 'Asset not found'));
    const [sources, keys]: [
      { network: string; users: string[]; first_seen: Date; last_seen: Date }[],
      { user_name: string; fingerprint: string; first_seen: Date }[],
    ] = await Promise.all([
      this.db.query(
        `SELECT network::text AS network, users, first_seen, last_seen FROM auth_known_sources
          WHERE asset_id = $1 ORDER BY last_seen DESC`,
        [assetId],
      ),
      this.db.query(
        `SELECT user_name, fingerprint, first_seen FROM auth_key_fingerprints
          WHERE asset_id = $1 ORDER BY user_name, first_seen`,
        [assetId],
      ),
    ]);
    return {
      readAt: asset.auth_log_cursor?.toISOString() ?? null,
      sources: sources.map((s) => ({
        network: s.network,
        users: s.users,
        firstSeen: s.first_seen.toISOString(),
        lastSeen: s.last_seen.toISOString(),
      })),
      keys: keys.map((k) => ({
        user: k.user_name,
        fingerprint: k.fingerprint,
        firstSeen: k.first_seen.toISOString(),
      })),
    };
  }

  settings(): Promise<AuthAlertSettings> {
    return authAlertSettings(this.db.manager);
  }

  async setSettings(body: AuthAlertSettings, actor: AuditActor): Promise<AuthAlertSettings> {
    const value = normalizeAuthAlerts(body);
    await this.db.getRepository(AppSetting).upsert({ key: AUTH_ALERTS_KEY, value }, ['key']);
    await this.audit.record(actor, 'settings.auth_alerts_changed', { details: { ...value } });
    return value;
  }

  private async assertAsset(id: string): Promise<void> {
    const rows = await this.db.query('SELECT 1 FROM assets WHERE id = $1', [id]);
    if (!rows.length) throw new NotFoundException(apiError('asset.not_found', 'Asset not found'));
  }
}

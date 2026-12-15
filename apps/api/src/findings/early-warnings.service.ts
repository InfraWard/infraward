import { apiError } from '../common/api-error.js';
import { ConflictException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import {
  AppSetting,
  CVE_WATCH_KEY,
  CveWatchFeed,
  cveWatchSettings,
  normalizeCveWatch,
} from '@infraward/domain';
import type {
  AssetType,
  CveWatchFeedStatus,
  CveWatchSettings,
  EarlyWarning,
  EarlyWarningPage,
  EarlyWarningState,
  Severity,
} from '@infraward/shared-types';
import { DataSource } from 'typeorm';
import type { AuditActor } from '../audit/audit-context.decorator.js';
import { AuditService } from '../audit/audit.service.js';
import type { EarlyWarningQueryDto } from './affected.dto.js';

interface Row {
  id: string;
  asset_id: string;
  asset_name: string;
  asset_type: AssetType;
  vulnerability_id: string;
  advisory_id: string;
  osv_ecosystem: string;
  package_name: string;
  installed_version: string;
  fixed_version: string | null;
  severity: Severity | null;
  summary: string | null;
  state: EarlyWarningState;
  resolution: string | null;
  detected_at: Date;
  resolved_at: Date | null;
}

/**
 * Avisos tempranos (issue #5, DESIGN §9): los crea y los cierra el worker (`cve.watch`); aquí se
 * leen, se descartan a mano y se ajusta el filtro de la vigilancia.
 */
@Injectable()
export class EarlyWarningsService {
  constructor(
    @InjectDataSource() private readonly db: DataSource,
    private readonly audit: AuditService,
  ) {}

  async list(query: EarlyWarningQueryDto): Promise<EarlyWarningPage> {
    const where = [`a.status <> 'retired'`];
    const params: unknown[] = [];
    if (query.state) {
      params.push(query.state);
      where.push(`w.state = $${params.length}`);
    }
    if (query.assetId) {
      params.push(query.assetId);
      where.push(`w.asset_id = $${params.length}`);
    }
    const from = `FROM early_warnings w JOIN assets a ON a.id = w.asset_id WHERE ${where.join(' AND ')}`;
    const [rows, [{ total }]]: [Row[], { total: number }[]] = await Promise.all([
      this.db.query(
        `SELECT w.*, a.name AS asset_name, a.type AS asset_type ${from}
          ORDER BY (w.state = 'open') DESC, w.detected_at DESC, w.id
          LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
        [...params, query.limit ?? 50, query.offset ?? 0],
      ),
      this.db.query(`SELECT count(*)::int AS total ${from}`, params),
    ]);
    return { items: rows.map(toEarlyWarning), total };
  }

  /** Lo descarta a mano (p. ej. el paquete no se usa); no vuelve a abrirse con el mismo aviso. */
  async dismiss(id: string, actor: AuditActor): Promise<EarlyWarning> {
    const [rows]: [Row[], number] = await this.db.query(
      `UPDATE early_warnings SET state = 'dismissed', resolved_at = now(),
              resolution = 'Descartado a mano'
        WHERE id = $1 AND state = 'open'
        RETURNING *`,
      [id],
    );
    if (!rows.length) {
      const exists = await this.db.query('SELECT 1 FROM early_warnings WHERE id = $1', [id]);
      if (!exists.length) throw new NotFoundException(apiError('early_warning.not_found', 'Warning not found'));
      throw new ConflictException(apiError('early_warning.closed', 'The warning is already closed'));
    }
    const [row] = rows;
    await this.audit.record(actor, 'vulnerabilities.early_warning_dismissed', {
      target: { type: 'vulnerability', label: row.vulnerability_id },
      details: { assetId: row.asset_id, package: row.package_name },
    });
    const [full]: Row[] = await this.db.query(
      `SELECT w.*, a.name AS asset_name, a.type AS asset_type
         FROM early_warnings w JOIN assets a ON a.id = w.asset_id WHERE w.id = $1`,
      [id],
    );
    return toEarlyWarning(full);
  }

  async feeds(): Promise<CveWatchFeedStatus[]> {
    const rows = await this.db.getRepository(CveWatchFeed).find({ order: { ecosystem: 'ASC' } });
    return rows.map((r) => ({
      ecosystem: r.ecosystem,
      cursor: r.cursor?.toISOString() ?? null,
      checkedAt: r.checkedAt?.toISOString() ?? null,
      lastError: r.lastError,
      lastErrorAt: r.lastErrorAt?.toISOString() ?? null,
    }));
  }

  settings(): Promise<CveWatchSettings> {
    return cveWatchSettings(this.db.manager);
  }

  async setSettings(body: CveWatchSettings, actor: AuditActor): Promise<CveWatchSettings> {
    const value = normalizeCveWatch(body);
    await this.db.getRepository(AppSetting).upsert({ key: CVE_WATCH_KEY, value }, ['key']);
    await this.audit.record(actor, 'settings.cve_watch_changed', {
      details: {
        enabled: value.enabled,
        minSeverity: value.minSeverity,
        includeUnrated: value.includeUnrated,
        kevOnly: value.kevOnly,
      },
    });
    return value;
  }
}

function toEarlyWarning(r: Row): EarlyWarning {
  return {
    id: r.id,
    assetId: r.asset_id,
    assetName: r.asset_name,
    assetType: r.asset_type,
    vulnerabilityId: r.vulnerability_id,
    advisoryId: r.advisory_id,
    osvEcosystem: r.osv_ecosystem,
    packageName: r.package_name,
    installedVersion: r.installed_version,
    fixedVersion: r.fixed_version,
    severity: r.severity,
    summary: r.summary,
    state: r.state,
    resolution: r.resolution,
    detectedAt: r.detected_at.toISOString(),
    resolvedAt: r.resolved_at?.toISOString() ?? null,
  };
}

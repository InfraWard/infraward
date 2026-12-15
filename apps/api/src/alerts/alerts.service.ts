import { apiError } from '../common/api-error.js';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  Logger,
  NotFoundException,
  type OnApplicationShutdown,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectDataSource } from '@nestjs/typeorm';
import {
  isForbiddenWebhookIp,
  parseWebhookUrl,
  WebhookTargetError,
} from '@infraward/connectors';
import { AlertChannel as AlertChannelEntity, Asset } from '@infraward/domain';
import {
  formatSecretRef,
  parseSecretRef,
  SecretsService,
} from '@infraward/secrets';
import {
  ALERT_CHANNELS_MAX,
  ALERTS_STATUS_KEY,
  alertAssetQueryIssues,
  alertScopeOrphaned,
  JOB_NAMES,
  type AlertChannel,
  type AssetSummary,
  type AlertsStatus,
  type AlertTestResult,
} from '@infraward/shared-types';
import { Redis } from 'ioredis';
import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';
import { DataSource, In, type EntityManager } from 'typeorm';
import type { AuditActor } from '../audit/audit-context.decorator.js';
import { AuditService } from '../audit/audit.service.js';
import type { EnvironmentVariables } from '../config/env.validation.js';
import { JobsService } from '../jobs/jobs.service.js';
import { writableSecretsProvider } from '../secrets/writable-provider.js';
import type { CreateAlertChannelDto, UpdateAlertChannelDto } from './alerts.dto.js';

/** Dónde van en el gestor de secretos la URL del webhook y su secreto de firma. */
const URL_SECRET = { path: 'webhook-url', field: 'url' } as const;
const SIGNING_SECRET = { path: 'webhook-signing', field: 'signing_secret' } as const;
type StoredSecret = typeof URL_SECRET | typeof SIGNING_SECRET;
/** Lo que espera la API a la prueba de un canal (un webhook lento o un SMTP con greylisting). */
const TEST_TIMEOUT_MS = 30_000;

/**
 * Canales de alertas fuera de la app (DESIGN §10). La API solo los guarda (el secreto de firma
 * en el gestor de secretos, como referencia) y encola la prueba: el envío, la resolución DNS y la
 * protección SSRF completa son del worker. Aquí se valida la forma de la URL para avisar pronto.
 */
@Injectable()
export class AlertsService implements OnApplicationShutdown {
  private readonly logger = new Logger(AlertsService.name);
  private client?: Redis;

  constructor(
    private readonly config: ConfigService<EnvironmentVariables, true>,
    @InjectDataSource() private readonly db: DataSource,
    private readonly secrets: SecretsService,
    private readonly jobs: JobsService,
    private readonly audit: AuditService,
  ) {}

  async onApplicationShutdown(): Promise<void> {
    await this.client?.quit().catch(() => undefined);
  }

  /** Lo que publica el worker al arrancar (SMTP configurado, webhooks http/privados). */
  async status(): Promise<AlertsStatus> {
    try {
      const raw = await this.redis().get(ALERTS_STATUS_KEY);
      const parsed = raw ? (JSON.parse(raw) as Partial<AlertsStatus>) : {};
      return {
        smtpConfigured: parsed.smtpConfigured ?? null,
        allowPrivate: parsed.allowPrivate ?? null,
        allowHttp: parsed.allowHttp ?? null,
      };
    } catch (error) {
      this.logger.warn(`Estado de las alertas: ${(error as Error).name}`);
      return { smtpConfigured: null, allowPrivate: null, allowHttp: null };
    }
  }

  async list(): Promise<AlertChannel[]> {
    const rows = await this.db
      .getRepository(AlertChannelEntity)
      .find({ order: { name: 'ASC', createdAt: 'ASC' } });
    const assets = await this.assetSummaries(rows.flatMap((r) => r.assetIds ?? []));
    return rows.map((r) => toChannel(r, assets));
  }

  async get(id: string): Promise<AlertChannel> {
    const row = await this.find(this.db.manager, id);
    return toChannel(row, await this.assetSummaries(row.assetIds ?? []));
  }

  /** Nombre y tipo de los assets elegidos que aún existen (los purgados no salen). */
  private async assetSummaries(ids: string[]): Promise<Map<string, AssetSummary>> {
    const unique = [...new Set(ids)];
    if (!unique.length) return new Map();
    const rows = await this.db.getRepository(Asset).find({
      select: { id: true, name: true, type: true, status: true },
      where: { id: In(unique) },
    });
    return new Map(
      rows.map((a) => [a.id, { id: a.id, name: a.name, type: a.type, status: a.status }]),
    );
  }

  /**
   * Filtro por asset del cuerpo (solo lo que trae): ids sin repetir y que existan, y el filtro
   * sin espacios y sin nada que la búsqueda ignoraría. Vacío = sin filtro (null). 400 si no vale.
   * `kept`: los que ya tenía el canal, que se pueden mantener aunque ya no existan (si no, editar
   * otra cosa de un canal con un asset purgado lo dejaría sin él y, si era el último, recibiendo
   * las de todos).
   */
  private async assetScope(
    body: { assetIds?: string[] | null; assetQuery?: string | null },
    kept: readonly string[] = [],
  ): Promise<Partial<Pick<AlertChannelEntity, 'assetIds' | 'assetQuery'>>> {
    const scope: Partial<Pick<AlertChannelEntity, 'assetIds' | 'assetQuery'>> = {};
    if (body.assetIds !== undefined) {
      const ids = [...new Set((body.assetIds ?? []).map((id) => id.toLowerCase()))];
      const added = ids.filter((id) => !kept.includes(id));
      if (added.length) {
        const found = await this.db
          .getRepository(Asset)
          .count({ where: { id: In(added) } });
        if (found !== added.length) throw new BadRequestException(apiError('alerts.asset_not_found', 'One of the picked assets does not exist'));
      }
      scope.assetIds = ids.length ? ids : null;
    }
    if (body.assetQuery !== undefined) {
      const query = body.assetQuery?.trim() ?? '';
      const [issue] = query ? alertAssetQueryIssues(query) : [];
      if (issue)
        throw new BadRequestException(
          apiError(
            'alerts.invalid_asset_query',
            'The asset filter is not valid at "{{raw}}" ({{reason}})',
            { raw: issue.raw, reason: ISSUE_TEXT[issue.kind] },
          ),
        );
      scope.assetQuery = query || null;
    }
    return scope;
  }

  async create(body: CreateAlertChannelDto, actor: AuditActor): Promise<AlertChannel> {
    const target = await this.target(body.type, body);
    if (body.type === 'email' && body.secret)
      throw new BadRequestException(apiError('alerts.email_no_signing_secret', 'An email channel has no signing secret'));
    const scope = await this.assetScope(body);
    const count = await this.db.getRepository(AlertChannelEntity).count();
    if (count >= ALERT_CHANNELS_MAX)
      throw new ConflictException(`At most ${ALERT_CHANNELS_MAX} channels`);
    const id = randomUUID();
    const stored: string[] = [];
    try {
      const config: AlertChannelEntity['config'] =
        'url' in target
          ? { host: target.host, urlRef: await this.storeSecret(id, URL_SECRET, target.url, null, stored) }
          : target;
      const secretRef = body.secret
        ? await this.storeSecret(id, SIGNING_SECRET, body.secret, null, stored)
        : null;
      await this.db.transaction(async (m) => {
        await m.insert(AlertChannelEntity, {
          id,
          name: body.name.trim(),
          type: body.type,
          enabled: body.enabled ?? true,
          kinds: body.kinds ?? null,
          includeAdminOnly: body.includeAdminOnly ?? false,
          assetIds: scope.assetIds ?? null,
          assetQuery: scope.assetQuery ?? null,
          config,
          secretRef,
        });
        await this.audit.record(actor, 'alerts.channel_created', {
          target: { type: 'alert_channel', id, label: body.name.trim() },
          details: {
            ...destination(config),
            type: body.type,
            enabled: body.enabled ?? true,
            ...scopeDetails(scope),
            ...('urlRef' in config ? { storedIn: parseSecretRef(config.urlRef).provider } : {}),
          },
          manager: m,
        });
      });
    } catch (error) {
      for (const ref of stored) await this.secrets.remove(baseOf(ref)).catch(() => undefined);
      throw error;
    }
    return this.get(id);
  }

  async update(
    id: string,
    body: UpdateAlertChannelDto,
    actor: AuditActor,
  ): Promise<AlertChannel> {
    const current = await this.find(this.db.manager, id);
    if (current.type === 'email' && body.secret)
      throw new BadRequestException(apiError('alerts.email_no_signing_secret', 'An email channel has no signing secret'));
    if (current.type === 'webhook' && body.recipients)
      throw new BadRequestException(apiError('alerts.webhook_no_recipients', 'A webhook has no recipients'));
    if (current.type === 'email' && body.url)
      throw new BadRequestException(apiError('alerts.email_no_url', 'An email channel has no URL'));
    const scope = await this.assetScope(body, current.assetIds ?? []);
    let config = current.config;
    if (body.url !== undefined || body.recipients !== undefined) {
      const target = await this.target(current.type, body);
      config =
        'url' in target
          ? {
              host: target.host,
              urlRef: await this.storeSecret(
                id,
                URL_SECRET,
                target.url,
                'urlRef' in current.config ? current.config.urlRef : null,
              ),
            }
          : target;
    }
    // Secreto de firma: uno nuevo se guarda (en su sitio si se puede); null lo quita al terminar.
    let secretRef = current.secretRef;
    let removeAfter: string | null = null;
    if (typeof body.secret === 'string')
      secretRef = await this.storeSecret(id, SIGNING_SECRET, body.secret, current.secretRef);
    else if (body.secret === null && current.secretRef) {
      secretRef = null;
      removeAfter = current.secretRef;
    }
    // La URL anterior, si estaba en otro sitio (otro proveedor), sobra.
    const oldUrl = 'urlRef' in current.config ? current.config.urlRef : null;
    const newUrl = 'urlRef' in config ? config.urlRef : null;
    const removeUrl = oldUrl && newUrl && baseOf(oldUrl) !== baseOf(newUrl) ? oldUrl : null;
    const changes: Partial<AlertChannelEntity> = {
      ...(body.name !== undefined ? { name: body.name.trim() } : {}),
      ...(body.enabled !== undefined ? { enabled: body.enabled } : {}),
      ...(body.kinds !== undefined ? { kinds: body.kinds } : {}),
      ...(body.includeAdminOnly !== undefined ? { includeAdminOnly: body.includeAdminOnly } : {}),
      ...scope,
      config,
      secretRef,
    };
    const fields = Object.keys(body).filter((k) => k !== 'secret');
    await this.db.transaction(async (m) => {
      await m.update(AlertChannelEntity, { id }, changes);
      await this.audit.record(actor, 'alerts.channel_updated', {
        target: { type: 'alert_channel', id, label: changes.name ?? current.name },
        details: {
          ...destination(config),
          type: current.type,
          fields,
          ...scopeDetails(scope),
          ...(body.secret !== undefined ? { secretChanged: true } : {}),
          ...(body.enabled === false ? { enabled: false } : {}),
        },
        manager: m,
      });
    });
    for (const ref of [removeAfter, removeUrl])
      if (ref) await this.secrets.remove(baseOf(ref)).catch(() => undefined);
    return this.get(id);
  }

  async remove(id: string, actor: AuditActor): Promise<void> {
    const current = await this.find(this.db.manager, id);
    await this.db.transaction(async (m) => {
      await m.delete(AlertChannelEntity, { id });
      await this.audit.record(actor, 'alerts.channel_deleted', {
        target: { type: 'alert_channel', id, label: current.name },
        details: { ...destination(current.config), type: current.type },
        manager: m,
      });
    });
    const refs = [
      current.secretRef,
      'urlRef' in current.config ? current.config.urlRef : null,
    ];
    for (const ref of refs)
      if (ref)
        await this.secrets.remove(baseOf(ref)).catch((error: unknown) =>
          this.logger.warn(`No se pudo borrar un secreto del canal: ${(error as Error).name}`),
        );
  }

  /** Mensaje de prueba: lo envía el worker y la API espera el resultado. */
  async test(id: string, actor: AuditActor): Promise<AlertTestResult> {
    const channel = await this.find(this.db.manager, id);
    const result = (await this.jobs.runQuick(
      JOB_NAMES.alertTest,
      { channelId: id },
      { idPrefix: 'alert-test-', timeoutMs: TEST_TIMEOUT_MS },
    )) ?? { ok: false, error: 'The worker did not answer in time' };
    await this.audit.tryRecord(actor, 'alerts.channel_tested', {
      target: { type: 'alert_channel', id, label: channel.name },
      outcome: result.ok ? 'success' : 'failure',
      details: {
        ...destination(channel.config),
        type: channel.type,
        ...(result.error ? { error: result.error } : {}),
      },
    });
    return result;
  }

  private async find(m: EntityManager, id: string): Promise<AlertChannelEntity> {
    const row = await m.findOneBy(AlertChannelEntity, { id });
    if (!row) throw new NotFoundException(apiError('alerts.channel_not_found', 'Channel not found'));
    return row;
  }

  /** Destino del canal según su tipo (la URL, validada, aún sin guardar); 400 si falta o no vale. */
  private async target(
    type: AlertChannelEntity['type'],
    body: { url?: string; recipients?: string[] },
  ): Promise<{ url: string; host: string } | { recipients: string[] }> {
    if (type === 'email') {
      if (!body.recipients?.length) throw new BadRequestException(apiError('alerts.recipients_missing', 'The recipients are missing'));
      if (body.url) throw new BadRequestException(apiError('alerts.email_no_url', 'An email channel has no URL'));
      return { recipients: [...new Set(body.recipients.map((r) => r.trim().toLowerCase()))] };
    }
    if (!body.url) throw new BadRequestException(apiError('alerts.webhook_url_missing', 'The webhook URL is missing'));
    if (body.recipients) throw new BadRequestException(apiError('alerts.webhook_no_recipients', 'A webhook has no recipients'));
    const status = await this.status();
    try {
      const url = parseWebhookUrl(body.url.trim(), { allowHttp: status.allowHttp === true });
      // Una IP literal se puede comprobar ya; los nombres los resuelve el worker al enviar.
      const host = url.hostname.replace(/^\[|\]$/g, '');
      if (isIP(host) && isForbiddenWebhookIp(host))
        throw new WebhookTargetError(
          'The address is not allowed (loopback, link-local or reserved)',
        );
      return { url: url.toString(), host: url.host };
    } catch (error) {
      if (error instanceof WebhookTargetError) throw new BadRequestException(error.message);
      throw error;
    }
  }

  /**
   * Guarda un secreto del canal (la URL o el de firma) y devuelve su referencia (`…#campo`): en su
   * sitio si su proveedor admite escritura; si no, en el primero que la admita. `stored` recoge lo
   * guardado para deshacerlo si falla el alta.
   */
  private async storeSecret(
    id: string,
    kind: StoredSecret,
    value: string,
    current: string | null,
    stored?: string[],
  ): Promise<string> {
    const same = current ? parseSecretRef(current) : null;
    const target =
      same && this.secrets.provider(same.provider).set
        ? formatSecretRef({ provider: same.provider, path: same.path })
        : formatSecretRef({
            provider: writableSecretsProvider(this.secrets, this.config),
            path: `alerts/${id}/${kind.path}`,
          });
    const base = await this.secrets.store(target, { [kind.field]: value });
    const ref = `${base}#${kind.field}`;
    stored?.push(ref);
    return ref;
  }

  private redis(): Redis {
    this.client ??= new Redis({
      host: this.config.get('REDIS_HOST', { infer: true }),
      port: this.config.get('REDIS_PORT', { infer: true }),
      password: this.config.get('REDIS_PASSWORD', { infer: true }),
      db: this.config.get('REDIS_DB', { infer: true }),
      maxRetriesPerRequest: 2,
    });
    return this.client;
  }
}

/** Por qué no vale un filtro de assets (los avisos de la búsqueda, para un filtro guardado). */
const ISSUE_TEXT: Record<ReturnType<typeof alertAssetQueryIssues>[number]['kind'], string> = {
  unknown_key: 'unknown key',
  wrong_scope: 'not an asset key',
  unsupported: 'not available yet',
  invalid_value: 'invalid value',
  empty_value: 'missing value',
  unclosed_quote: 'unclosed quote',
  too_long: 'too long',
};

/** El filtro por asset para la auditoría: cuántos assets y el filtro (nunca hay secretos). */
function scopeDetails(
  scope: Partial<Pick<AlertChannelEntity, 'assetIds' | 'assetQuery'>>,
): Record<string, string | number | null> {
  return {
    ...(scope.assetIds !== undefined ? { assets: scope.assetIds?.length ?? 0 } : {}),
    ...(scope.assetQuery !== undefined ? { assetQuery: scope.assetQuery } : {}),
  };
}

/** Referencia sin `#campo` (la que se borra en el gestor). */
function baseOf(ref: string): string {
  const { provider, path } = parseSecretRef(ref);
  return formatSecretRef({ provider, path });
}

/** Destino para la auditoría: el host del webhook o cuántos destinatarios (nunca la ruta). */
function destination(config: AlertChannelEntity['config']): Record<string, string | number> {
  if ('host' in config) return { host: config.host };
  return { recipients: config.recipients.length };
}

function toChannel(
  row: AlertChannelEntity,
  assets: ReadonlyMap<string, AssetSummary>,
): AlertChannel {
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    enabled: row.enabled,
    kinds: row.kinds,
    includeAdminOnly: row.includeAdminOnly,
    assetIds: row.assetIds,
    assets: (row.assetIds ?? []).flatMap((id) => assets.get(id) ?? []),
    missingAssetIds: (row.assetIds ?? []).filter((id) => !assets.has(id)),
    assetScopeOrphaned: alertScopeOrphaned(row, assets),
    assetQuery: row.assetQuery,
    host: 'host' in row.config ? row.config.host : null,
    recipients: 'recipients' in row.config ? row.config.recipients : null,
    hasSecret: !!row.secretRef,
    secretProvider:
      'urlRef' in row.config ? parseSecretRef(row.config.urlRef).provider : null,
    lastSuccessAt: row.lastSuccessAt?.toISOString() ?? null,
    lastErrorAt: row.lastErrorAt?.toISOString() ?? null,
    lastError: row.lastError,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

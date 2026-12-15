// Alertas fuera de la app (DESIGN §10): canales que reciben lo mismo que la campana.
import type { AssetSummary } from './assets.js';
import type { NotificationItem, NotificationKind } from './inventory.js';
import {
  matchesInventoryQuery,
  parseSearchQuery,
  SEARCH_QUERY_MAX_LENGTH,
  type InventoryQueryContext,
  type InventoryQueryNode,
  type ParsedSearchQuery,
  type SearchIssue,
} from './search-query.js';

/** Tipos de canal: webhook genérico (POST JSON firmado) y correo (SMTP del worker). */
export const ALERT_CHANNEL_TYPES = ['webhook', 'email'] as const;
export type AlertChannelType = (typeof ALERT_CHANNEL_TYPES)[number];

export const ALERT_CHANNEL_NAME_MAX = 100;
export const ALERT_WEBHOOK_URL_MAX = 2048;
/** Secreto de firma del webhook (HMAC-SHA256): solo se escribe, nunca se devuelve. */
export const ALERT_WEBHOOK_SECRET_MIN = 16;
export const ALERT_WEBHOOK_SECRET_MAX = 256;
export const ALERT_EMAIL_RECIPIENTS_MAX = 20;
/** Canales como mucho (cada notificación sale una vez por canal). */
export const ALERT_CHANNELS_MAX = 20;
/** Assets concretos que puede elegir un canal. */
export const ALERT_ASSET_IDS_MAX = 50;
/** Filtro de assets de un canal: la sintaxis de búsqueda del inventario (DESIGN §15). */
export const ALERT_ASSET_QUERY_MAX = SEARCH_QUERY_MAX_LENGTH;

/** Cabeceras del webhook: evento, fecha (segundos Unix) y firma `sha256=<hex>` de `<fecha>.<cuerpo>`. */
export const ALERT_WEBHOOK_EVENT_HEADER = 'x-infraward-event';
export const ALERT_WEBHOOK_TIMESTAMP_HEADER = 'x-infraward-timestamp';
export const ALERT_WEBHOOK_SIGNATURE_HEADER = 'x-infraward-signature';

export interface AlertChannel {
  id: string;
  name: string;
  type: AlertChannelType;
  enabled: boolean;
  /** Tipos de notificación que recibe; null = todos. */
  kinds: NotificationKind[] | null;
  /** También las que solo ven los admins (p. ej. «credencial revelada»). */
  includeAdminOnly: boolean;
  /**
   * Assets elegidos (cada uno con todo lo que contiene); null = sin elegir. Con `assetQuery`, hay
   * que cumplir los dos. Sin ninguno de los dos, el canal recibe las de todos. Incluye los que ya
   * no existen (ver `missingAssetIds`).
   */
  assetIds: string[] | null;
  /** Los assets elegidos que aún existen, con su nombre (para enseñarlos). */
  assets: AssetSummary[];
  /** Los assets elegidos que ya no existen (purgados): no casan con nada. */
  missingAssetIds: string[];
  /**
   * Ya no existe ninguno de los assets elegidos: el canal **no recibe nada** (no pasa a recibirlo
   * todo) hasta que se edite. Distinto de un canal sin assets ni filtro, que lo recibe todo.
   */
  assetScopeOrphaned: boolean;
  /** Filtro de assets con la sintaxis de búsqueda del inventario (`tag:prod tipo:host`). */
  assetQuery: string | null;
  /**
   * Webhook: solo el host. La URL completa suele llevar un token (Slack, Discord, ntfy…): se guarda
   * en el gestor de secretos y nunca vuelve a la web.
   */
  host: string | null;
  /** Correo: los destinatarios. */
  recipients: string[] | null;
  /** Webhook: hay secreto de firma (el valor nunca sale de la API). */
  hasSecret: boolean;
  /** Proveedor de secretos en el que están la URL y el secreto de firma del webhook. */
  secretProvider: string | null;
  lastSuccessAt: string | null;
  lastErrorAt: string | null;
  /** Último error (sin cuerpo ni URL: código HTTP o del servidor de correo). */
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAlertChannelRequest {
  name: string;
  type: AlertChannelType;
  enabled?: boolean;
  kinds?: NotificationKind[] | null;
  includeAdminOnly?: boolean;
  /**
   * Assets concretos (y lo que contienen); null o vacío = sin elegir. Al editar se pueden mantener
   * los que ya tenía el canal aunque ya no existan; los nuevos tienen que existir.
   */
  assetIds?: string[] | null;
  /** Filtro con la sintaxis de búsqueda del inventario; null o vacío = sin filtro. */
  assetQuery?: string | null;
  /** Webhook: la URL (se guarda en el gestor de secretos). */
  url?: string;
  recipients?: string[];
  /** Webhook: secreto de firma (opcional; sin él, el envío va sin firma). */
  secret?: string;
}

/** Cambios de un canal: el tipo no cambia; `url` la sustituye; `secret: null` quita la firma. */
export interface UpdateAlertChannelRequest {
  name?: string;
  enabled?: boolean;
  kinds?: NotificationKind[] | null;
  includeAdminOnly?: boolean;
  assetIds?: string[] | null;
  assetQuery?: string | null;
  url?: string;
  recipients?: string[];
  secret?: string | null;
}

/** Lo que sabe la API del envío por correo (la configuración SMTP vive en el worker). */
export interface AlertsStatus {
  /** El worker tiene SMTP configurado (lo publica al arrancar); null si no se sabe. */
  smtpConfigured: boolean | null;
  /** El worker acepta webhooks a IPs privadas (ALERTS_WEBHOOK_ALLOW_PRIVATE). */
  allowPrivate: boolean | null;
  /** El worker acepta webhooks por `http:` (ALERTS_WEBHOOK_ALLOW_HTTP). */
  allowHttp: boolean | null;
}

/** Clave de Redis con el estado que publica el worker para la API (`AlertsStatus`). */
export const ALERTS_STATUS_KEY = 'infraward:alerts:status';

export interface AlertTestResult {
  ok: boolean;
  /** Código HTTP o del servidor de correo; null si fue bien. */
  error: string | null;
}

/** Envía una notificación por un canal (uno por notificación y canal; con reintentos). */
export interface AlertDeliverJobData {
  notificationId: string;
  channelId: string;
  /**
   * Filtro por asset del canal que deja fuera parte de los ítems: los ids de los que sí salen
   * (lo decide el líder al repartir). Sin él, la notificación sale entera.
   */
  itemIds?: string[];
}

export interface AlertDeliverJobResult {
  ok: boolean;
  /** Canal desactivado o borrado entretanto: no se envía. */
  skipped?: boolean;
}

/** Mensaje de prueba por un canal (lo espera la API con `runQuick`). */
export interface AlertTestJobData {
  channelId: string;
}

/** Cuerpo JSON del webhook. Nunca facts, conexión ni credenciales: lo mismo que la campana. */
export interface AlertWebhookPayload {
  /** `notification` o, en la prueba, `test`. */
  event: 'notification' | 'test';
  id: string;
  kind: NotificationKind | 'test';
  message: string;
  asset: { id: string | null; name: string | null } | null;
  items: { id: string; name: string; type: string }[];
  total: number;
  /**
   * El filtro por asset del canal ha dejado fuera parte de los assets: el total original (`items` y
   * `total` son ya solo los que le interesan al canal). null si sale entera.
   */
  filteredFrom: number | null;
  createdAt: string;
  /** Enlace a la web (con ALERTS_PUBLIC_URL); null si no está configurada. */
  url: string | null;
}

// --- Filtro por asset de un canal (DESIGN §10) ---

/** Lo que dice un canal de qué assets quiere las alertas. */
export interface AlertAssetScope {
  assetIds: readonly string[] | null;
  assetQuery: string | null;
}

/**
 * ¿Limita el canal por asset? Sin assets elegidos ni filtro, recibe las de todos. Un canal cuyos
 * assets elegidos ya no existen sigue limitando (no recibe nada): eso no es «sin configurar».
 */
export function alertHasAssetScope(scope: AlertAssetScope): boolean {
  return !!scope.assetIds?.length || !!scope.assetQuery?.trim();
}

/**
 * Canal huérfano: tenía assets elegidos y ya no existe ninguno. Con «assets y filtro, los dos»,
 * ningún asset puede cumplirlo, así que no recibe nada (ni las de otros assets ni las que no son
 * de ninguno) hasta que alguien lo edite. `existing`: los elegidos que aún existen.
 */
export function alertScopeOrphaned(
  scope: Pick<AlertAssetScope, 'assetIds'>,
  existing: { has(id: string): boolean },
): boolean {
  const ids = scope.assetIds ?? [];
  return ids.length > 0 && !ids.some((id) => existing.has(id));
}

/**
 * Lo que no vale de un filtro guardado: todo lo que la búsqueda interactiva ignoraría con aviso
 * (una clave mal escrita, una de vulnerabilidades, un valor no válido…), porque en un canal nadie
 * lo vería y filtraría otra cosa. Vacío si se puede guardar.
 */
export function alertAssetQueryIssues(query: string): SearchIssue[] {
  return parseSearchQuery(query, 'inventory').issues;
}

/** Un asset al que se refiere una notificación, con lo que hace falta para filtrarlo. */
export interface AlertAssetContext extends InventoryQueryNode {
  id: string;
  /** Antepasados `contains` (del padre hacia arriba). */
  ancestorIds: readonly string[];
}

/**
 * Los assets de una notificación: el principal (el padre de lo descubierto, la raíz que falló, el
 * asset de los CVE…) y los de `items` (no los CVE), sin repetir.
 */
export function notificationAssetIds(n: {
  assetId: string | null;
  items: readonly Pick<NotificationItem, 'id' | 'type'>[] | null;
}): string[] {
  const ids = [
    n.assetId,
    ...(n.items ?? []).filter((i) => i.type !== 'vulnerability').map((i) => i.id),
  ];
  return [...new Set(ids.filter((id): id is string => !!id))];
}

/** El filtro de un canal ya analizado (null si no tiene). */
export function parseAlertAssetQuery(scope: Pick<AlertAssetScope, 'assetQuery'>): ParsedSearchQuery | null {
  return scope.assetQuery?.trim() ? parseSearchQuery(scope.assetQuery, 'inventory') : null;
}

/**
 * ¿Le interesa al canal este asset? Tiene que cumplir **todo** lo que el canal pide: si hay assets
 * elegidos, ser uno de ellos o estar dentro (antepasados `contains`, como las reglas de acceso); y
 * si hay filtro, cumplirlo. `parsed`: el filtro ya analizado (se reutiliza entre assets).
 */
export function alertScopeMatchesAsset(
  scope: AlertAssetScope,
  parsed: ParsedSearchQuery | null,
  asset: AlertAssetContext,
  ctx: InventoryQueryContext = {},
): boolean {
  const ids = scope.assetIds ?? [];
  if (ids.length && !ids.includes(asset.id) && !asset.ancestorIds.some((a) => ids.includes(a)))
    return false;
  // Un filtro guardado sin términos (no debería haberlo: la API lo rechaza) no deja pasar nada.
  if (scope.assetQuery?.trim())
    return !!parsed?.terms.length && matchesInventoryQuery(asset, parsed, ctx);
  return true;
}

/** Lo que sale por un canal de una notificación: sus ítems (quizá recortados). */
export interface AlertScopeSelection {
  items: NotificationItem[];
  /** Se han quitado ítems de assets que no le interesan al canal. */
  trimmed: boolean;
}

/**
 * Qué sale de una notificación por un canal (null = nada). Sin filtro por asset, entera. Con
 * filtro, cuentan los assets de los que trata: los de `items` que no son CVE si los hay (lo
 * descubierto, lo que falló, lo que caduca…; el principal es entonces el contexto, p. ej. el padre)
 * y, si no, el principal (el asset de los CVE). Si alguno encaja, sale **solo con los que encajan**
 * (los CVE se quedan: son del principal). Una notificación sin assets, o cuyos assets ya no existen
 * (no están en `contexts`), solo sale por los canales sin filtro.
 */
export function alertScopeSelect(
  scope: AlertAssetScope,
  n: { assetId: string | null; items: readonly NotificationItem[] | null },
  contexts: ReadonlyMap<string, AlertAssetContext>,
  ctx: InventoryQueryContext = {},
  parsed: ParsedSearchQuery | null = parseAlertAssetQuery(scope),
): AlertScopeSelection | null {
  const items = [...(n.items ?? [])];
  if (!alertHasAssetScope(scope)) return { items, trimmed: false };
  const matches = (id: string) => {
    const asset = contexts.get(id);
    return !!asset && alertScopeMatchesAsset(scope, parsed, asset, ctx);
  };
  const assetItems = items.filter((i) => i.type !== 'vulnerability');
  if (!assetItems.length) return n.assetId && matches(n.assetId) ? { items, trimmed: false } : null;
  const kept = items.filter((i) => i.type === 'vulnerability' || matches(i.id));
  if (kept.length === items.length) return { items, trimmed: false };
  return kept.some((i) => i.type !== 'vulnerability') ? { items: kept, trimmed: true } : null;
}

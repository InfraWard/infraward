import { createHmac } from 'node:crypto';
import {
  groupedMessage,
  type AlertChannel,
  type GroupedNotificationKind,
  type Notification,
} from '@infraward/domain';
import {
  andMore,
  pluralMessage,
  renderUiMessage,
  trimEndChar,
  uiMessage,
  type AlertWebhookPayload,
  type NotificationItem,
} from '@infraward/shared-types';

/** Lo que sale de una notificación hacia fuera: lo mismo que enseña la campana. */
export type AlertSource = Pick<
  Notification,
  'id' | 'kind' | 'assetId' | 'assetName' | 'message' | 'items' | 'total' | 'createdAt'
> &
  Partial<Pick<Notification, 'audienceRoles'>> & {
    /** Recortada por el filtro por asset del canal: el total original. */
    filteredFrom?: number;
  };

const GROUPED_KINDS: ReadonlySet<string> = new Set<GroupedNotificationKind>([
  'asset_created',
  'asset_missing',
  'asset_reactivated',
  'asset_retired',
]);

/**
 * La notificación tal y como sale por un canal cuyo filtro por asset deja fuera parte de sus
 * ítems (DESIGN §10): solo los ítems de `itemIds`, el total de esos y el mensaje rehecho con
 * ellos, para no nombrar assets que el canal no quiere. `filteredFrom`: el total original.
 */
export function scopedSource(n: AlertSource, itemIds: readonly string[]): AlertSource {
  const keep = new Set(itemIds);
  const items = n.items.filter((i) => keep.has(i.id));
  if (items.length === n.items.length) return n;
  const assets = items.filter((i) => i.type !== 'vulnerability');
  return {
    ...n,
    items,
    total: items.length,
    message: scopedMessage(n, assets),
    filteredFrom: n.total,
  };
}

function scopedMessage(n: AlertSource, assets: readonly NotificationItem[]): string {
  if (GROUPED_KINDS.has(n.kind))
    return groupedMessage(n.kind as GroupedNotificationKind, n.assetName, assets);
  const names = assets.slice(0, 5);
  const more = andMore(assets.length, 5);
  switch (n.kind) {
    case 'expiry_warning': {
      // «Expiry: a (domain) expires in 7 days; b (certificate) …»: se conservan las partes de los
      // que quedan (con su fecha); si no está en el mensaje (más de 5), solo nombre y tipo.
      const parts = n.message
        .slice(n.message.indexOf(': ') + 2)
        .replace(/ and \d+ more$/, '')
        .split('; ');
      const phrase = (i: NotificationItem) =>
        parts.find((p) => p.startsWith(`${i.name} (`)) ??
        `${i.name} (${renderUiMessage(uiMessage(i.type === 'domain' ? 'messages.domain' : 'messages.certificate'))})`;
      return renderUiMessage(
        uiMessage('messages.expiry_warning', {
          head: pluralMessage('messages.expiry_head', assets.length),
          parts: names.map(phrase),
          more,
        }),
      );
    }
    case 'dns_dangling':
      return renderUiMessage(
        pluralMessage('messages.dns_dangling', assets.length, {
          names: names.map((i) => i.name).join(', '),
          more,
        }),
      );
    default:
      return renderUiMessage(
        uiMessage('messages.scoped_items', {
          parent: n.assetName ? uiMessage('messages.parent_prefix', { name: n.assetName }) : '',
          count: assets.length,
          total: n.total,
          names: names.map((i) => i.name).join(', '),
          more,
        }),
      );
  }
}

/** Enlace a la web: el CVE (si solo hay uno), el asset o la lista de vulnerabilidades. */
export function alertLink(n: AlertSource, publicUrl: string | undefined): string | null {
  if (!publicUrl) return null;
  const base = trimEndChar(publicUrl, '/');
  const cves = n.items.filter((i) => i.type === 'vulnerability');
  if (cves.length === 1) return `${base}/vulnerabilities/${encodeURIComponent(cves[0]!.id)}`;
  if (n.assetId) return `${base}/assets/${encodeURIComponent(n.assetId)}`;
  if (cves.length) return `${base}/vulnerabilities`;
  return base;
}

export function webhookPayload(
  n: AlertSource,
  publicUrl: string | undefined,
  event: AlertWebhookPayload['event'] = 'notification',
): AlertWebhookPayload {
  return {
    event,
    id: n.id,
    kind: event === 'test' ? 'test' : n.kind,
    message: n.message,
    asset: n.assetId || n.assetName ? { id: n.assetId, name: n.assetName } : null,
    items: n.items.map((i) => ({ id: i.id, name: i.name, type: i.type })),
    total: n.total,
    filteredFrom: n.filteredFrom ?? null,
    createdAt: n.createdAt.toISOString(),
    url: alertLink(n, publicUrl),
  };
}

/** Firma del webhook: `sha256=<hex>` de HMAC-SHA256(secreto, `<fecha>.<cuerpo>`). */
export function webhookSignature(secret: string, timestamp: number, body: string): string {
  const signed = `${timestamp}.${body}`;
  return `sha256=${createHmac('sha256', secret).update(signed).digest('hex')}`;
}

/** ¿Le llega esta notificación a este canal? Filtro de tipos y de las solo para admins. */
export function channelAccepts(
  channel: Pick<AlertChannel, 'enabled' | 'kinds' | 'includeAdminOnly'>,
  n: Pick<AlertSource, 'kind' | 'audienceRoles'>,
): boolean {
  if (!channel.enabled) return false;
  if (channel.kinds && !channel.kinds.includes(n.kind)) return false;
  // Las restringidas a algunos roles (hoy: solo admins) solo salen por los canales que lo piden.
  if (n.audienceRoles?.length && !channel.includeAdminOnly) return false;
  return true;
}

/** Asunto y cuerpo (texto y HTML mínimo) del correo de una notificación, en inglés como su `message`. */
export function emailContent(
  n: AlertSource,
  publicUrl: string | undefined,
): { subject: string; text: string; html: string } {
  const link = alertLink(n, publicUrl);
  const subject = `[InfraWard] ${n.message}`.replace(/[\r\n]+/g, ' ').slice(0, 200);
  const lines = [n.message, ''];
  for (const item of n.items) lines.push(`- ${item.name}`);
  if (n.total > n.items.length) lines.push(`… and ${n.total - n.items.length} more`);
  const filtered =
    n.filteredFrom !== undefined
      ? `Only this channel's assets: ${n.total} of ${n.filteredFrom}.`
      : null;
  if (filtered) lines.push('', filtered);
  if (link) lines.push('', link);
  const esc = (s: string) =>
    s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const items = n.items.map((i) => `<li>${esc(i.name)}</li>`).join('');
  const html = [
    `<p>${esc(n.message)}</p>`,
    n.items.length ? `<ul>${items}</ul>` : '',
    n.total > n.items.length ? `<p>… and ${n.total - n.items.length} more</p>` : '',
    filtered ? `<p><small>${esc(filtered)}</small></p>` : '',
    link ? `<p><a href="${esc(link)}">Open in InfraWard</a></p>` : '',
  ].join('');
  return { subject, text: lines.join('\n'), html };
}

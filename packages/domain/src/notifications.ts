import {
  andMore,
  NOTIFICATION_MAX_ITEMS,
  pluralMessage,
  renderUiMessage,
  uiMessage,
  type UiMessage,
  type NotificationItem,
  type NotificationKind,
} from '@infraward/shared-types';
import type { EntityManager } from 'typeorm';
import { Notification } from './notification.entity.js';

/** Notificaciones agrupadas por descubrimiento y padre (las de altas, bajas y reapariciones). */
export type GroupedNotificationKind = Exclude<
  NotificationKind,
  | 'reconcile_failed'
  | 'expiry_warning'
  | 'dns_dangling'
  | 'vulnerability_kev'
  | 'vault_revealed'
  | 'finding_acceptance_expired'
  | 'connection_suggested'
  | 'vulnerability_early_warning'
  | 'auth_alert'
>;

/**
 * Texto de una notificación agrupada: «pve-pruebas: 1 new — test (lxc)», «pve-pruebas: 3
 * missing — a, b, c». Solo nombres y tipos.
 */
export function groupedText(
  kind: GroupedNotificationKind,
  parentName: string | null,
  items: readonly NotificationItem[],
): UiMessage {
  return uiMessage('messages.assets_grouped', {
    parent: parentName ? uiMessage('messages.parent_prefix', { name: parentName }) : '',
    head: pluralMessage(`messages.${kind}`, items.length),
    names: items
      .slice(0, 5)
      .map((i) => `${i.name} (${i.type})`)
      .join(', '),
    more: andMore(items.length, 5),
  });
}

/** El mismo texto, en inglés (el `message` de la notificación). */
export function groupedMessage(
  kind: GroupedNotificationKind,
  parentName: string | null,
  items: readonly NotificationItem[],
): string {
  return renderUiMessage(groupedText(kind, parentName, items));
}

/** Guarda una notificación agrupada (nada si no hay assets). */
export async function notifyAssets(
  m: EntityManager,
  kind: GroupedNotificationKind,
  parent: { id: string; name: string } | null,
  items: readonly NotificationItem[],
): Promise<void> {
  if (items.length === 0) return;
  const text = groupedText(kind, parent?.name ?? null, items);
  await m.insert(Notification, {
    kind,
    assetId: parent?.id ?? null,
    assetName: parent?.name ?? null,
    message: renderUiMessage(text),
    text,
    items: items.slice(0, NOTIFICATION_MAX_ITEMS),
    total: items.length,
  });
}

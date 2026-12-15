import type { ParsedAuthEvent, ParsedAuthLog } from '@infraward/connectors';
import { DEFAULT_AUTH_ALERT_SETTINGS } from '@infraward/shared-types';
import { describe, expect, it, vi } from 'vitest';
import { AUTH_LOG_OVERLAP_MS, AuthLogIngest, nextAuthLogCursor } from './auth-log-ingest.js';

vi.mock('@infraward/domain', () => ({
  Notification: class Notification {},
  authAlertSettings: async () => DEFAULT_AUTH_ALERT_SETTINGS,
}));

interface Row {
  at: Date;
  kind: string;
  user: string | null;
  source_ip: string | null;
  method: string | null;
}

/** Base falsa: lo justo de assets, auth_events y notificaciones para el ingest. */
function fakeDb(cursor: Date | null) {
  const state = { cursor, events: [] as Row[], notifications: [] as { message: string }[], sources: [] as string[] };
  const m = {
    query: async (sql: string, params: unknown[]) => {
      if (sql.includes('FROM assets')) return [{ name: 'web-1', auth_log_cursor: state.cursor }];
      if (sql.includes('UPDATE assets')) {
        state.cursor = params[1] as Date;
        return [];
      }
      if (sql.includes('INSERT INTO auth_events')) {
        for (const x of JSON.parse(params[1] as string) as { at: string; kind: string; user: string | null; ip: string | null; method: string | null }[]) {
          // Como PostgreSQL: una IP que inet no acepta tumba el INSERT entero.
          if (x.ip !== null && !/^[0-9a-f:.]+$/i.test(x.ip)) throw new Error('invalid input syntax for type inet');
          state.events.push({ at: new Date(x.at), kind: x.kind, user: x.user, source_ip: x.ip, method: x.method });
        }
        return [];
      }
      if (sql.includes('FROM auth_events WHERE asset_id = $1 AND at >= $2'))
        return state.events.filter((e) => e.at >= (params[1] as Date));
      if (sql.includes('INSERT INTO auth_known_sources')) {
        state.sources.push(params[1] as string);
        return [];
      }
      return [];
    },
    insert: async (_entity: unknown, value: { message: string }) => {
      state.notifications.push(value);
    },
  };
  const db = { transaction: (fn: (em: typeof m) => Promise<unknown>) => fn(m) };
  return { db, state };
}

const config = (own = '') => ({
  get: (key: string) => (key === 'AUTH_EVENTS_RETENTION_DAYS' ? 3650 : key === 'AUTH_OWN_SOURCES' ? own : undefined),
});

const ev = (min: number, over: Partial<ParsedAuthEvent> = {}): ParsedAuthEvent => ({
  at: new Date(Date.UTC(2026, 10, 3, 10, min)),
  kind: 'ssh_ok',
  user: 'alice',
  sourceIp: '192.0.2.5',
  method: 'publickey',
  ...over,
});
const log = (events: ParsedAuthEvent[]): ParsedAuthLog => ({ events, keys: [] });
const service = (db: unknown, own = '') => new AuthLogIngest(config(own) as never, db as never);

describe('nextAuthLogCursor', () => {
  const readAt = new Date(Date.UTC(2026, 10, 3, 11, 0));

  it('con el reloj del servidor menos el margen, aunque el del worker vaya adelantado', () => {
    // Servidor una hora por detrás: el cursor no se va a su futuro (se saltaría eventos).
    const serverNow = new Date(readAt.getTime() - 3_600_000);
    expect(nextAuthLogCursor(null, { events: [ev(1)], serverNow }, readAt).getTime()).toBe(
      serverNow.getTime() - AUTH_LOG_OVERLAP_MS,
    );
    // Nunca hacia atrás.
    expect(nextAuthLogCursor(readAt, { events: [], serverNow }, readAt)).toEqual(readAt);
  });

  it('sin la hora del servidor: lo último visto o readAt menos el margen, nunca al futuro', () => {
    expect(nextAuthLogCursor(null, { events: [ev(59)] }, readAt)).toEqual(ev(59).at);
    expect(nextAuthLogCursor(null, { events: [ev(1)] }, readAt).getTime()).toBe(readAt.getTime() - AUTH_LOG_OVERLAP_MS);
    const later = new Date(readAt.getTime() + 3_600_000);
    expect(nextAuthLogCursor(later, { events: [] }, readAt)).toEqual(later);
    expect(nextAuthLogCursor(null, { events: [{ ...ev(0), at: later }] }, readAt)).toEqual(readAt);
  });
});

describe('AuthLogIngest', () => {
  it('una IP inválida no tumba el lote ni bloquea el cursor', async () => {
    const { db, state } = fakeDb(new Date(Date.UTC(2026, 10, 3, 9, 0)));
    const readAt = new Date(Date.UTC(2026, 10, 3, 10, 5));
    const r = await service(db).ingest(
      'a1',
      log([ev(1, { kind: 'ssh_fail', sourceIp: "1.2.3.4');DROP" }), ev(2, { kind: 'ssh_fail', sourceIp: 'fe80::1%eth0' })]),
      readAt,
    );
    expect(r.events).toBe(2);
    expect(state.events.map((e) => e.source_ip)).toEqual([null, null]);
    expect(state.cursor).toEqual(ev(2).at);
  });

  it('la lectura solapada no repite lo ya guardado (pero sí un evento igual que es nuevo)', async () => {
    const { db, state } = fakeDb(new Date(Date.UTC(2026, 10, 3, 9, 0)));
    const ingest = service(db);
    await ingest.ingest('a1', log([ev(1, { kind: 'ssh_fail' })]), new Date(Date.UTC(2026, 10, 3, 10, 2)));
    expect(state.cursor).toEqual(ev(1).at);
    // La siguiente lectura vuelve a traer el de las 10:01 y otro idéntico nuevo en el mismo segundo.
    const second = await ingest.ingest(
      'a1',
      log([ev(1, { kind: 'ssh_fail' }), ev(1, { kind: 'ssh_fail' }), ev(3, { kind: 'ssh_fail' })]),
      new Date(Date.UTC(2026, 10, 3, 10, 4)),
    );
    expect(second.events).toBe(2);
    expect(state.events).toHaveLength(3);
  });

  it('las cuentas de InfraWard solo se ignoran desde las IPs de InfraWard', async () => {
    const own = ev(1, { user: 'inventory', sourceIp: '198.51.100.7' });
    const stolen = ev(2, { user: 'infraward-admin', sourceIp: '203.0.113.9' });
    const { db, state } = fakeDb(new Date(Date.UTC(2026, 10, 3, 9, 0)));
    const r = await service(db, '198.51.100.8').ingest('a1', log([own, stolen]), new Date(Date.UTC(2026, 10, 3, 10, 5)), ['198.51.100.7']);
    // El de la IP de InfraWard no aprende red ni avisa; el otro avisa como red nueva.
    expect(state.sources).toEqual(['203.0.113.0/24']);
    expect(r.alerts).toBe(1);
    expect(state.notifications[0]!.message).toContain('203.0.113.9');
  });

  it('AUTH_OWN_SOURCES también cuenta como IP propia', async () => {
    const { db, state } = fakeDb(new Date(Date.UTC(2026, 10, 3, 9, 0)));
    const r = await service(db, '198.51.100.8, 2001:db8::1').ingest(
      'a1',
      log([ev(1, { user: 'inventory', sourceIp: '198.51.100.8' }), ev(2, { user: 'inventory', sourceIp: '2001:DB8::1' })]),
      new Date(Date.UTC(2026, 10, 3, 10, 5)),
    );
    expect(r.alerts).toBe(0);
    expect(state.sources).toEqual([]);
  });
});

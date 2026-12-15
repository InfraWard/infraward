import type { ConfigService } from '@nestjs/config';
import type { SecretsService } from '@infraward/secrets';
import type { DataSource } from 'typeorm';
import { describe, expect, it, vi } from 'vitest';
import type { EnvironmentVariables } from '../config/env.validation.js';
import type { JobQueues } from '../jobs/job-queues.js';
import { AlertDelivery } from './alert-delivery.js';
import type { EmailSender } from './email-sender.js';

const N1 = '00000000-0000-4000-8000-000000000001';
const N2 = '00000000-0000-4000-8000-000000000002';
const N3 = '00000000-0000-4000-8000-000000000003';
const HOST = '00000000-0000-4000-8000-0000000000a1';
const CT = '00000000-0000-4000-8000-0000000000a2';
const WEB = '00000000-0000-4000-8000-0000000000a3';
const OTHER = '00000000-0000-4000-8000-0000000000a4';
const PROJECT = '00000000-0000-4000-8000-0000000000b1';

interface FakeChannel {
  id: string;
  name?: string;
  enabled: boolean;
  kinds: null;
  includeAdminOnly: boolean;
  assetIds?: string[] | null;
  assetQuery?: string | null;
}
const CHANNEL: FakeChannel = { id: 'c1', enabled: true, kinds: null, includeAdminOnly: false };

interface PendingRow {
  id: string;
  kind: string;
  audience_roles: string[] | null;
  asset_id?: string | null;
  items?: { id: string; name: string; type: string }[] | null;
}

/** Fila de `loadAlertAssetContexts` (sin facts completos: solo las rutas que lee). */
function assetRow(
  id: string,
  name: string,
  type: string,
  extra: { tags?: string[]; projects?: string[]; ancestors?: string[]; ip?: string } = {},
) {
  return {
    id,
    name,
    type,
    status: 'active',
    roles: [],
    tags: extra.tags ?? [],
    discovered_name: name,
    display_name: null,
    effective_projects: extra.projects ?? [],
    connection_host: null,
    default_ipv4: extra.ip ?? null,
    docker_state: null,
    proxmox_status: null,
    proxmox_interfaces: null,
    proxmox_net0: null,
    ancestor_ids: extra.ancestors ?? null,
  };
}

/** BD falsa: la tanda pendiente, las consultas que llegan y si la transacción se confirmó. */
function setup(
  add: (...args: unknown[]) => Promise<unknown>,
  options: {
    channels?: FakeChannel[];
    pending?: PendingRow[];
    assets?: ReturnType<typeof assetRow>[];
  } = {},
) {
  const pending = options.pending ?? [
    { id: N1, kind: 'asset_created', audience_roles: null },
    { id: N2, kind: 'asset_created', audience_roles: null },
  ];
  const committed: string[][] = [];
  const assetQueries: unknown[][] = [];
  const db = {
    getRepository: () => ({ find: () => Promise.resolve(options.channels ?? [CHANNEL]) }),
    query: (sql: string) =>
      Promise.resolve(sql.includes('FROM projects') ? [{ id: PROJECT, name: 'Web' }] : []),
    transaction: async (fn: (m: unknown) => Promise<unknown>) => {
      const queries: string[] = [];
      const m = {
        query: (sql: string, params: unknown[] = []) => {
          const verb = sql.trim().split(/\s+/)[0]!;
          queries.push(verb);
          if (verb === 'WITH') {
            assetQueries.push(params);
            const ids = params[0] as string[];
            return Promise.resolve((options.assets ?? []).filter((a) => ids.includes(a.id)));
          }
          // Cuáles de los assets elegidos por los canales existen (canales huérfanos).
          if (sql.includes('FROM assets')) {
            const ids = params[0] as string[];
            return Promise.resolve(
              (options.assets ?? []).filter((a) => ids.includes(a.id)).map((a) => ({ id: a.id })),
            );
          }
          return Promise.resolve(verb === 'SELECT' ? pending : []);
        },
      };
      // Como PostgreSQL: si la función lanza, nada de lo que hizo queda.
      const result = await fn(m);
      committed.push(queries);
      return result;
    },
  };
  const queues = { add: vi.fn(add) };
  const delivery = new AlertDelivery(
    { get: () => undefined } as unknown as ConfigService<EnvironmentVariables, true>,
    db as unknown as DataSource,
    queues as unknown as JobQueues,
    {} as SecretsService,
    {} as EmailSender,
  );
  const jobIds = () => queues.add.mock.calls.map((c) => (c[2] as { jobId: string }).jobId);
  const jobData = (jobId: string) =>
    queues.add.mock.calls.find((c) => (c[2] as { jobId: string }).jobId === jobId)?.[1];
  const warn = vi.spyOn(
    (delivery as unknown as { logger: { warn(m: string): void } }).logger,
    'warn',
  ).mockImplementation(() => undefined);
  return { delivery, queues, committed, assetQueries, jobIds, jobData, warn };
}

describe('AlertDelivery.dispatch', () => {
  it('encola un envío por notificación y canal y solo entonces las marca', async () => {
    const { delivery, committed, jobIds } = setup(() => Promise.resolve());
    await expect(delivery.dispatch()).resolves.toBe(2);
    expect(jobIds()).toEqual([`alert-${N1}-c1`, `alert-${N2}-c1`]);
    // Leer (bloqueando), encolar y marcar en la misma transacción; sin filtro por asset, ni
    // siquiera se leen los assets.
    expect(committed).toEqual([['SELECT', 'UPDATE']]);
  });

  it('si Redis falla a medias, no se marca ninguna: la siguiente pasada las reparte', async () => {
    let calls = 0;
    const { delivery, committed } = setup(() =>
      ++calls === 2 ? Promise.reject(new Error('Redis caído')) : Promise.resolve(),
    );
    await expect(delivery.dispatch()).rejects.toThrow('Redis caído');
    expect(committed).toEqual([]);
  });

  it('el filtro por asset: un asset elegido (con lo que contiene) y/o un filtro de búsqueda', async () => {
    const { delivery, committed, assetQueries, jobIds } = setup(() => Promise.resolve(), {
      channels: [
        CHANNEL,
        // El servidor elegido: también lo que hay dentro (el CT y sus contenedores).
        { ...CHANNEL, id: 'host', assetIds: [HOST] },
        { ...CHANNEL, id: 'prod', assetQuery: 'tag:prod' },
        { ...CHANNEL, id: 'project', assetQuery: 'proyecto:web' },
        // La IP es del CT, que en N1 es el contexto (el padre), no lo descubierto: no le llega.
        { ...CHANNEL, id: 'net', assetQuery: 'ip:10.0.0.0/24' },
        // Los dos: hay que cumplir los dos.
        { ...CHANNEL, id: 'both', assetIds: [HOST], assetQuery: 'tag:prod' },
        { ...CHANNEL, id: 'one-of-two', assetIds: [OTHER], assetQuery: 'nombre:web' },
        { ...CHANNEL, id: 'other', assetIds: [OTHER] },
        // Vacío equivale a sin filtro.
        { ...CHANNEL, id: 'empty', assetIds: [], assetQuery: '  ' },
      ],
      pending: [
        // Un contenedor nuevo dentro del CT (el CT es el principal).
        {
          id: N1,
          kind: 'asset_created',
          audience_roles: null,
          asset_id: CT,
          items: [{ id: WEB, name: 'web', type: 'container' }],
        },
        // CVE en un servidor de otro árbol: los CVE de `items` no son assets.
        {
          id: N2,
          kind: 'vulnerability_kev',
          audience_roles: null,
          asset_id: OTHER,
          items: [{ id: 'CVE-2026-0001', name: 'CVE-2026-0001', type: 'vulnerability' }],
        },
        // Sin assets: solo por los canales sin filtro.
        { id: N3, kind: 'expiry_warning', audience_roles: null, asset_id: null, items: [] },
      ],
      assets: [
        assetRow(CT, 'ct-docker', 'lxc', { ancestors: [HOST], ip: '10.0.0.5' }),
        assetRow(WEB, 'web', 'container', { ancestors: [CT, HOST], tags: ['prod'] }),
        assetRow(OTHER, 'otro', 'server', { projects: [PROJECT] }),
      ],
    });
    await delivery.dispatch();
    expect(jobIds().toSorted()).toEqual(
      [
        `alert-${N1}-c1`,
        `alert-${N1}-host`,
        `alert-${N1}-prod`,
        `alert-${N1}-both`,
        `alert-${N1}-empty`,
        `alert-${N2}-c1`,
        `alert-${N2}-project`,
        `alert-${N2}-other`,
        `alert-${N2}-empty`,
        `alert-${N3}-c1`,
        `alert-${N3}-empty`,
      ].toSorted(),
    );
    // Una sola consulta de assets para toda la tanda, sin los CVE (y la de los elegidos).
    expect(committed).toEqual([['SELECT', 'WITH', 'SELECT', 'UPDATE']]);
    expect((assetQueries[0]![0] as string[]).toSorted()).toEqual([CT, WEB, OTHER].toSorted());
  });

  it('un asset que ya no existe no casa con ningún filtro', async () => {
    const { delivery, jobIds } = setup(() => Promise.resolve(), {
      channels: [CHANNEL, { ...CHANNEL, id: 'host', assetIds: [HOST] }],
      pending: [
        { id: N1, kind: 'asset_missing', audience_roles: null, asset_id: HOST, items: null },
      ],
      assets: [],
    });
    await delivery.dispatch();
    expect(jobIds()).toEqual([`alert-${N1}-c1`]);
  });

  it('con varios assets, el envío lleva solo los ítems de los que encajan', async () => {
    const items = [
      { id: WEB, name: 'web', type: 'container' },
      { id: OTHER, name: 'otro', type: 'server' },
    ];
    const { delivery, jobIds, jobData } = setup(() => Promise.resolve(), {
      channels: [CHANNEL, { ...CHANNEL, id: 'host', assetIds: [HOST] }],
      pending: [{ id: N1, kind: 'asset_missing', audience_roles: null, asset_id: null, items }],
      assets: [
        assetRow(HOST, 'pve', 'server'),
        assetRow(WEB, 'web', 'container', { ancestors: [CT, HOST] }),
        assetRow(OTHER, 'otro', 'server'),
      ],
    });
    await delivery.dispatch();
    expect(jobIds()).toEqual([`alert-${N1}-c1`, `alert-${N1}-host`]);
    // Sin filtro, entera (sin itemIds); con filtro, solo `web`.
    expect(jobData(`alert-${N1}-c1`)).toEqual({ notificationId: N1, channelId: 'c1' });
    expect(jobData(`alert-${N1}-host`)).toEqual({
      notificationId: N1,
      channelId: 'host',
      itemIds: [WEB],
    });
  });

  it('un canal cuyos assets elegidos ya no existen no recibe nada (no pasa a recibirlo todo) y avisa', async () => {
    const { delivery, jobIds, warn } = setup(() => Promise.resolve(), {
      channels: [
        CHANNEL,
        { ...CHANNEL, id: 'orphan', name: 'guardia', assetIds: [HOST] } as FakeChannel,
      ],
      pending: [
        { id: N1, kind: 'asset_created', audience_roles: null, asset_id: CT, items: [{ id: WEB, name: 'web', type: 'container' }] },
        { id: N2, kind: 'expiry_warning', audience_roles: null, asset_id: null, items: [] },
      ],
      assets: [assetRow(CT, 'ct', 'lxc'), assetRow(WEB, 'web', 'container', { ancestors: [CT] })],
    });
    await delivery.dispatch();
    expect(jobIds()).toEqual([`alert-${N1}-c1`, `alert-${N2}-c1`]);
    // Un aviso por pasada, no uno por notificación.
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]![0]).toContain('"guardia"');
    expect(warn.mock.calls[0]![0]).toContain('receives nothing');
  });
});

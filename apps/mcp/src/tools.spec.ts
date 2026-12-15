import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMIT, TOOLS } from './tools.js';
import { clientWith } from './test/helpers.js';

const ID = '7b0b8f8e-2d1c-4a39-9a51-2f7f8a1c0d11';

function find(name: string) {
  const def = TOOLS.find((t) => t.name === name);
  if (!def) throw new Error(`no existe ${name}`);
  return def;
}

const asset = {
  id: ID,
  type: 'server',
  name: 'web-1',
  displayName: null,
  discoveredName: 'web-1',
  status: 'active',
  roles: ['docker_host'],
  tags: ['prod'],
  projects: [],
  naturalKey: 'machine-id',
  missingSince: null,
  updatedAt: '2026-11-22T10:00:00.000Z',
  facts: { os: { family: 'Debian' } },
  credentials: { privateKey: 'secret://local/x#key' },
};

describe('herramientas', () => {
  it('tienen nombres únicos y descripciones con el endpoint', () => {
    const names = TOOLS.map((t) => t.name);
    expect(new Set(names).size).toBe(names.length);
    for (const t of TOOLS) {
      expect(t.name).toMatch(/^(list|get)_[a-z_]+$/);
      expect(t.description).toMatch(/GET \//);
    }
  });

  it('list_assets pasa los filtros, pagina y resume cada asset', async () => {
    const { client, calls } = clientWith(() => ({
      body: { items: [asset], total: 3 },
    }));
    const res = (await find('list_assets').run(client, {
      type: 'server',
      q: 'web',
      facts: { os: { family: 'Debian' } },
      limit: 1,
    })) as {
      items: Record<string, unknown>[];
      nextOffset: number | null;
      total: number;
    };
    const { url } = calls[0];
    expect(url.pathname).toBe('/api/assets');
    expect(Object.fromEntries(url.searchParams)).toEqual({
      type: 'server',
      q: 'web',
      facts: '{"os":{"family":"Debian"}}',
      limit: '1',
      offset: '0',
    });
    expect(res.total).toBe(3);
    expect(res.nextOffset).toBe(1);
    expect(res.items[0]).not.toHaveProperty('facts');
    expect(res.items[0]).not.toHaveProperty('credentials');
  });

  it('list_assets incluye los facts si se piden y acaba en la última página', async () => {
    const { client, calls } = clientWith(() => ({
      body: { items: [asset], total: 21 },
    }));
    const res = (await find('list_assets').run(client, {
      includeFacts: true,
      offset: 20,
    })) as {
      items: Record<string, unknown>[];
      nextOffset: number | null;
    };
    expect(calls[0].url.searchParams.get('limit')).toBe(String(DEFAULT_LIMIT));
    expect(res.items[0].facts).toEqual(asset.facts);
    expect(res.nextOffset).toBeNull();
  });

  it('get_asset quita las referencias de credenciales', async () => {
    const { client, calls } = clientWith(() => ({ body: asset }));
    const res = await find('get_asset').run(client, { id: ID });
    expect(calls[0].url.pathname).toBe(`/api/assets/${ID}`);
    expect(res).not.toHaveProperty('credentials');
    expect(res).toMatchObject({ name: 'web-1', facts: asset.facts });
  });

  it.each([
    ['get_asset_relations', { id: ID }, `/api/assets/${ID}/relations`],
    ['get_asset_domains', { id: ID }, `/api/assets/${ID}/domains`],
    [
      'get_vulnerability',
      { id: 'CVE-2024-3094' },
      '/api/vulnerabilities/CVE-2024-3094',
    ],
    ['get_dashboard_summary', {}, '/api/dashboard'],
    ['list_projects', {}, '/api/projects'],
    ['get_project', { id: ID }, `/api/projects/${ID}`],
    ['list_tags', {}, '/api/tags'],
  ])('%s llama a su endpoint', async (name, args, path) => {
    const { client, calls } = clientWith(() => ({ body: {} }));
    await find(name).run(client, args);
    expect(calls).toHaveLength(1);
    expect(calls[0].url.pathname).toBe(path);
    expect(calls[0].init.method).toBe('GET');
  });

  it('list_vulnerabilities traduce los filtros de findings', async () => {
    const { client, calls } = clientWith(() => ({
      body: { items: [{ vulnerabilityId: 'CVE-1' }], total: 1 },
    }));
    const res = await find('list_vulnerabilities').run(client, {
      status: 'open',
      minSeverity: 'HIGH',
      fixable: true,
      kev: true,
      minEpss: 0.5,
      exposure: 'public',
      projectId: ID,
      includeNoise: false,
    });
    expect(calls[0].url.pathname).toBe('/api/vulnerabilities');
    expect(Object.fromEntries(calls[0].url.searchParams)).toEqual({
      status: 'open',
      minSeverity: 'HIGH',
      fixable: 'true',
      kev: 'true',
      minEpss: '0.5',
      exposure: 'public',
      projectId: ID,
      includeNoise: 'false',
      limit: String(DEFAULT_LIMIT),
      offset: '0',
    });
    expect(res).toMatchObject({ total: 1, returned: 1, nextOffset: null });
  });

  it('get_asset_vulnerabilities conserva lo que añade la API a la página', async () => {
    const { client, calls } = clientWith(() => ({
      body: { items: [], total: 0, scan: { status: 'completed' } },
    }));
    const res = await find('get_asset_vulnerabilities').run(client, {
      id: ID,
      minPriority: 'high',
    });
    expect(calls[0].url.pathname).toBe(`/api/assets/${ID}/vulnerabilities`);
    expect(calls[0].url.searchParams.get('minPriority')).toBe('high');
    expect(res).toMatchObject({
      scan: { status: 'completed' },
      total: 0,
      nextOffset: null,
    });
  });

  it('list_expirations repite kinds y valida limit', async () => {
    const { client, calls } = clientWith(() => ({ body: { items: [] } }));
    const def = find('list_expirations');
    await def.run(client, {
      kinds: ['certificate'],
      horizonDays: 30,
      limit: 20,
    });
    expect(calls[0].url.pathname).toBe('/api/dashboard/widgets/expirations');
    expect(calls[0].url.search).toBe(
      '?kinds=certificate&horizonDays=30&limit=20',
    );
    const { z } = await import('zod');
    expect(z.object(def.inputSchema).safeParse({ limit: 7 }).success).toBe(
      false,
    );
    expect(z.object(def.inputSchema).safeParse({ limit: 5 }).success).toBe(
      true,
    );
  });

  it('list_notifications y list_job_runs paginan', async () => {
    const { client, calls } = clientWith(() => ({
      body: { items: [{}, {}], total: 5, unread: 1 },
    }));
    const notes = await find('list_notifications').run(client, { limit: 2 });
    expect(notes).toMatchObject({ unread: 1, nextOffset: 2 });
    await find('list_job_runs').run(client, {
      assetId: ID,
      state: 'failed',
      offset: 2,
    });
    expect(calls[1].url.pathname).toBe('/api/jobs');
    expect(Object.fromEntries(calls[1].url.searchParams)).toEqual({
      assetId: ID,
      state: 'failed',
      limit: String(DEFAULT_LIMIT),
      offset: '2',
    });
  });
});

import { describe, expect, it } from 'vitest';
import {
  alertAssetQueryIssues,
  alertHasAssetScope,
  alertScopeMatchesAsset,
  alertScopeOrphaned,
  alertScopeSelect,
  notificationAssetIds,
  type AlertAssetContext,
  type AlertAssetScope,
} from './alerts.js';
import type { NotificationItem } from './inventory.js';
import type { InventoryQueryContext } from './search-query.js';

const asset = (over: Partial<AlertAssetContext> = {}): AlertAssetContext => ({
  id: 'a',
  name: 'web-1',
  discoveredName: null,
  type: 'server',
  status: 'active',
  runtimeState: null,
  roles: [],
  tags: [],
  projects: [],
  ips: [],
  ancestorIds: [],
  ...over,
});

describe('filtro por asset de los canales de alertas', () => {
  /** ¿Sale una notificación cuyo asset principal (sin ítems) es este? */
  const accepts = (
    scope: AlertAssetScope,
    assets: AlertAssetContext[],
    ctx: InventoryQueryContext = {},
  ) =>
    assets.length
      ? assets.some(
          (a) =>
            alertScopeSelect(scope, { assetId: a.id, items: [] }, new Map([[a.id, a]]), ctx) !==
            null,
        )
      : alertScopeSelect(scope, { assetId: null, items: [] }, new Map(), ctx) !== null;

  it('sin assets elegidos ni filtro (o vacíos), el canal no limita', () => {
    expect(alertHasAssetScope({ assetIds: null, assetQuery: null })).toBe(false);
    expect(alertHasAssetScope({ assetIds: [], assetQuery: '   ' })).toBe(false);
    expect(alertHasAssetScope({ assetIds: ['a'], assetQuery: null })).toBe(true);
    expect(alertHasAssetScope({ assetIds: null, assetQuery: 'tag:prod' })).toBe(true);
    // Sin filtro sale siempre, también sin assets.
    expect(accepts({ assetIds: null, assetQuery: null }, [])).toBe(true);
  });

  it('un asset elegido vale para él y todo lo que contiene', () => {
    const scope = { assetIds: ['host'], assetQuery: null };
    expect(accepts(scope, [asset({ id: 'host' })])).toBe(true);
    expect(accepts(scope, [asset({ id: 'ct', ancestorIds: ['host'] })])).toBe(true);
    expect(accepts(scope, [asset({ id: 'otro' })])).toBe(false);
  });

  it('el filtro usa la sintaxis de búsqueda del inventario', () => {
    const prod = asset({ tags: ['prod'], ips: ['10.0.0.7'], projects: ['p1'] });
    const ctx = { projects: [{ id: 'p1', name: 'Tienda' }] };
    const byQuery = (assetQuery: string) => accepts({ assetIds: null, assetQuery }, [prod], ctx);
    expect(byQuery('tag:prod')).toBe(true);
    expect(byQuery('tag:prod -tipo:servidor')).toBe(false);
    expect(byQuery('ip:10.0.0.0/24 nombre:web')).toBe(true);
    expect(byQuery('proyecto:tienda')).toBe(true);
    expect(byQuery('tag:dev')).toBe(false);
  });

  it('con assets elegidos y filtro, hay que cumplir los dos', () => {
    const scope = { assetIds: ['host'], assetQuery: 'tag:prod' };
    // Dentro de un elegido y con el tag: sí.
    expect(accepts(scope, [asset({ id: 'host', tags: ['prod'] })])).toBe(true);
    expect(accepts(scope, [asset({ id: 'ct', ancestorIds: ['host'], tags: ['prod'] })])).toBe(true);
    // Solo uno de los dos: no.
    expect(accepts(scope, [asset({ id: 'host' })])).toBe(false);
    expect(accepts(scope, [asset({ id: 'otro', tags: ['prod'] })])).toBe(false);
    expect(alertScopeMatchesAsset(scope, null, asset({ id: 'host', tags: ['prod'] }))).toBe(
      false,
    );
  });

  it('las alertas sin asset (o con sus assets purgados) solo salen por los canales sin filtro', () => {
    const none = { assetId: null, items: [] };
    expect(alertScopeSelect({ assetIds: null, assetQuery: null }, none, new Map())).toEqual({
      items: [],
      trimmed: false,
    });
    for (const scope of [
      { assetIds: ['x'], assetQuery: null },
      { assetIds: null, assetQuery: 'tag:prod' },
      { assetIds: ['x'], assetQuery: 'tag:prod' },
    ]) {
      expect(alertScopeSelect(scope, none, new Map())).toBeNull();
      // Un asset que ya no existe (no está en el mapa) no casa con nada, ni siquiera si era el elegido.
      expect(alertScopeSelect(scope, { assetId: 'x', items: [] }, new Map())).toBeNull();
    }
  });

  it('con varios assets, sale solo con los que encajan; el principal es el contexto', () => {
    const scope = { assetIds: null, assetQuery: 'tag:prod' };
    const contexts = new Map(
      [
        asset({ id: 'pve', tags: ['prod'] }),
        asset({ id: 'ct1', type: 'lxc', tags: ['prod'], ancestorIds: ['pve'] }),
        asset({ id: 'ct2', type: 'lxc', ancestorIds: ['pve'] }),
      ].map((a) => [a.id, a]),
    );
    const items: NotificationItem[] = [
      { id: 'ct1', name: 'ct1', type: 'lxc' },
      { id: 'ct2', name: 'ct2', type: 'lxc' },
    ];
    expect(alertScopeSelect(scope, { assetId: 'pve', items }, contexts)).toEqual({
      items: [items[0]],
      trimmed: true,
    });
    // Todos encajan: sale entera.
    expect(
      alertScopeSelect({ assetIds: ['pve'], assetQuery: null }, { assetId: 'pve', items }, contexts),
    ).toEqual({ items, trimmed: false });
    // Ningún ítem encaja: no sale, aunque el principal (el padre) sí cumpla el filtro.
    expect(
      alertScopeSelect(scope, { assetId: 'pve', items: [items[1]!] }, contexts),
    ).toBeNull();
  });

  it('las de CVE se filtran por su asset principal y salen con todos sus CVE', () => {
    const contexts = new Map([['web', asset({ id: 'web', tags: ['prod'] })]]);
    const items: NotificationItem[] = [
      { id: 'CVE-2026-0001', name: 'CVE-2026-0001 (openssl)', type: 'vulnerability' },
      { id: 'CVE-2026-0002', name: 'CVE-2026-0002 (curl)', type: 'vulnerability' },
    ];
    const n = { assetId: 'web', items };
    expect(alertScopeSelect({ assetIds: null, assetQuery: 'tag:prod' }, n, contexts)).toEqual({
      items,
      trimmed: false,
    });
    expect(alertScopeSelect({ assetIds: null, assetQuery: 'tag:dev' }, n, contexts)).toBeNull();
  });

  it('un canal es huérfano si ya no existe ninguno de sus assets elegidos', () => {
    expect(alertScopeOrphaned({ assetIds: ['a', 'b'] }, new Set())).toBe(true);
    expect(alertScopeOrphaned({ assetIds: ['a', 'b'] }, new Set(['b']))).toBe(false);
    // Sin assets elegidos no es huérfano: recibe las de todos (o lo que diga su filtro).
    expect(alertScopeOrphaned({ assetIds: null }, new Set())).toBe(false);
    expect(alertScopeOrphaned({ assetIds: [] }, new Map())).toBe(false);
  });

  it('los assets de una notificación: el principal y los de items, sin CVE ni repetidos', () => {
    expect(
      notificationAssetIds({
        assetId: 'p',
        items: [
          { id: 'c1', type: 'container' },
          { id: 'p', type: 'server' },
          { id: 'CVE-2026-0001', type: 'vulnerability' },
        ],
      }),
    ).toEqual(['p', 'c1']);
    expect(notificationAssetIds({ assetId: null, items: null })).toEqual([]);
  });

  it('un filtro guardado no admite lo que la búsqueda ignoraría con aviso', () => {
    expect(alertAssetQueryIssues('tag:prod -estado:retirado ip:10.0.0.0/8')).toEqual([]);
    expect(alertAssetQueryIssues('tga:prod').map((i) => i.kind)).toEqual(['unknown_key']);
    expect(alertAssetQueryIssues('cve:CVE-2026').map((i) => i.kind)).toEqual(['wrong_scope']);
    expect(alertAssetQueryIssues('tipo:nada').map((i) => i.kind)).toEqual(['invalid_value']);
  });
});

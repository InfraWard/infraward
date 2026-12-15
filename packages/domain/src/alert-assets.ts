import type { AlertAssetContext } from '@infraward/shared-types';
import type { EntityManager } from 'typeorm';
import {
  ASSET_SEARCH_FIELDS_SELECT,
  assetRuntimeDetail,
  assetSearchIps,
  runtimeState,
  type AssetSearchFieldsRow,
} from './asset-search-fields.js';
import { MAX_TREE_DEPTH } from './asset-tree.js';

interface AlertAssetRow extends AssetSearchFieldsRow {
  id: string;
  name: string;
  discovered_name: string | null;
  display_name: string | null;
  status: AlertAssetContext['status'];
  roles: string[] | null;
  tags: string[] | null;
  effective_projects: string[] | null;
  ancestor_ids: string[] | null;
}

/**
 * Lo que necesita el filtro por asset de los canales de alertas (DESIGN §10) de cada uno de los
 * assets dados: lo que mira la búsqueda del inventario y sus antepasados `contains`. Dos
 * consultas para toda la tanda, sin facts completos ni credenciales. Los que ya no existen no
 * salen en el mapa.
 */
export async function loadAlertAssetContexts(
  m: EntityManager,
  ids: readonly string[],
): Promise<Map<string, AlertAssetContext>> {
  const unique = [...new Set(ids)];
  if (!unique.length) return new Map();
  const rows: AlertAssetRow[] = await m.query(
    `WITH RECURSIVE up AS (
       SELECT a.id AS origin, a.id, 0 AS depth, ARRAY[a.id] AS path
         FROM assets a
        WHERE a.id = ANY($1::uuid[])
       UNION ALL
       SELECT up.origin, r.parent_id, up.depth + 1, up.path || r.parent_id
         FROM up
         JOIN asset_relations r ON r.child_id = up.id AND r.type = 'contains'
        WHERE NOT r.parent_id = ANY(up.path)
          AND up.depth < $2
     )
     SELECT a.id, a.name, a.type, a.status, a.roles, a.tags,
            a.discovered_name, a.display_name, a.effective_projects,
            ${ASSET_SEARCH_FIELDS_SELECT},
            (SELECT array_agg(up.id ORDER BY up.depth) FROM up
              WHERE up.origin = a.id AND up.depth > 0) AS ancestor_ids
       FROM assets a
      WHERE a.id = ANY($1::uuid[])`,
    [unique, MAX_TREE_DEPTH],
  );
  return new Map(rows.map((r) => [r.id, toContext(r)]));
}

function toContext(r: AlertAssetRow): AlertAssetContext {
  const detail = assetRuntimeDetail(r);
  return {
    id: r.id,
    name: r.name,
    // Como en el árbol: el descubierto solo cuenta si el asset está renombrado.
    discoveredName: r.display_name ? r.discovered_name : null,
    type: r.type,
    status: r.status,
    runtimeState: detail ? runtimeState(detail) : null,
    roles: r.roles ?? [],
    tags: r.tags ?? [],
    projects: r.effective_projects ?? [],
    ips: assetSearchIps(r),
    ancestorIds: r.ancestor_ids ?? [],
  };
}

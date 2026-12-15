import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { inRange, kernelPackageUse, versionScheme } from '@infraward/domain';
import {
  AFFECTED_SEARCH_LIMIT,
  type AffectedSearchItem,
  type AffectedSearchResult,
  type AffectedState,
  type AssetType,
} from '@infraward/shared-types';
import { DataSource } from 'typeorm';
import type { AffectedSearchQueryDto } from './affected.dto.js';

interface Row {
  asset_id: string;
  asset_name: string;
  asset_type: AssetType;
  name: string;
  src_name: string | null;
  version: string;
  src_version: string | null;
  ecosystem: string;
  os_family: string | null;
  os_name: string | null;
  running_kernel: string | null;
}

/**
 * «¿Estoy afectado?» (issue #5, DESIGN §9): busca un paquete (o su paquete de origen) en los
 * paquetes de los SBOMs guardados y, si se da un rango, compara versiones con las reglas de la
 * distro. No toca la BD de Trivy ni ninguna máquina: responde al momento, y el resultado es
 * posible hasta que un escaneo lo confirme.
 */
@Injectable()
export class AffectedSearchService {
  constructor(@InjectDataSource() private readonly db: DataSource) {}

  async search(query: AffectedSearchQueryDto): Promise<AffectedSearchResult> {
    const name = query.package.trim().toLowerCase();
    // En Ubuntu el kernel sale de `linux-signed` y `linux-meta`, pero sus avisos son de `linux`.
    const sources = [name, `${name}-signed`, `${name}-meta`];
    const rows: Row[] = await this.db.query(
      `SELECT p.asset_id, a.name AS asset_name, a.type AS asset_type, p.name, p.src_name,
              p.version, p.src_version, p.ecosystem, s.os_family, s.os_name,
              a.facts->'os'->>'kernel' AS running_kernel
         FROM packages p
         JOIN assets a ON a.id = p.asset_id
         JOIN sboms s ON s.id = p.sbom_id
        WHERE a.status <> 'retired'
          AND (lower(p.name) = $1 OR lower(p.src_name) = ANY($2::text[]))
          AND ($3::text IS NULL OR lower(s.os_family) = lower($3))
          AND ($4::text IS NULL OR s.os_name LIKE $4 || '%')
        ORDER BY a.name, a.id, p.name
        LIMIT $5`,
      [name, sources, query.osFamily ?? null, query.osVersion ?? null, AFFECTED_SEARCH_LIMIT + 1],
    );
    const truncated = rows.length > AFFECTED_SEARCH_LIMIT;
    const items = rows.slice(0, AFFECTED_SEARCH_LIMIT).map((r) => this.item(r, query));
    const assets = new Set(items.map((i) => i.assetId));
    const affected = new Set(
      items.filter((i) => i.state === 'affected').map((i) => i.assetId),
    );
    return { items, assets: assets.size, affectedAssets: affected.size, truncated };
  }

  private item(r: Row, query: AffectedSearchQueryDto): AffectedSearchItem {
    const version = r.src_version ?? r.version;
    const ranged = !!(query.introduced || query.fixed || query.lastAffected);
    const scheme = versionScheme(r.ecosystem);
    let state: AffectedState = 'installed';
    if (ranged)
      state = !scheme
        ? 'unknown'
        : inRange(scheme, version, {
              introduced: query.introduced,
              fixed: query.fixed,
              lastAffected: query.lastAffected,
            })
          ? 'affected'
          : 'not_affected';
    const kernel = kernelPackageUse({
      packageName: r.name,
      installedVersion: r.version,
      runningKernel: r.running_kernel,
      assetType: r.asset_type,
    });
    return {
      assetId: r.asset_id,
      assetName: r.asset_name,
      assetType: r.asset_type,
      packageName: r.name,
      srcName: r.src_name,
      version,
      ecosystem: r.ecosystem,
      osFamily: r.os_family,
      osName: r.os_name,
      state,
      kernel: kernel?.use ?? null,
      runningKernel: kernel?.use === 'other' ? kernel.running : null,
    };
  }
}

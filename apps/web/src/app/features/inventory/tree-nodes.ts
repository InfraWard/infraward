import { activeLocale } from '../../core/i18n/i18n';
import { translate } from '@jsverse/transloco';
import {
  DEFAULT_EXPIRY_WARNING_DAYS,
  expiryLevel,
  type Attention,
  type DnsCheckLevel,
  type AssetRuntimeState,
  type AssetTreeSummaryNode,
  type QuickFilter,
  type Severity,
} from '@infraward/shared-types';
import type { TreeNode } from '@openng/optimus-ui/api';
import {
  ASSET_STATUS_LABELS,
  ASSET_TYPE_LABELS,
  SEVERITY_ORDER,
} from '../../shared/labels';

/** Fila del treeTable: el resumen del asset más lo que se calcula para pintarlo. */
export interface InventoryRow {
  id: string;
  name: string;
  /** Nombre descubierto, solo si está renombrado. */
  discoveredName: string | null;
  type: AssetTreeSummaryNode['type'];
  status: AssetTreeSummaryNode['status'];
  roles: string[];
  tags: string[];
  /** Proyectos (heredados incluidos). */
  projects: string[];
  address: string | null;
  runtimeState: AssetRuntimeState | null;
  runtimeDetail: string | null;
  /** Certificados: «caduca en 12 días» y si avisa (caducado o menos de 30 días). */
  /** Caducidad (certificados y dominios) con su nivel según los umbrales de aviso. */
  expiry: {
    label: string;
    warn: boolean;
    severity: 'danger' | 'warn' | 'success';
    date: string;
  } | null;
  /** Registros DNS: aviso de colgante sin marcar como esperado. */
  dnsWarning: DnsCheckLevel | null;
  /** Peor severidad con findings abiertos (null si no hay). */
  worst: Severity | null;
  /** CRITICAL y HIGH abiertos con parche (lo que hay que atender primero). */
  fixableCritical: number;
  fixableHigh: number;
  /** «791 abiertos: 20 CRITICAL · 183 HIGH · …» para el tooltip. */
  findingsSummary: string;
  /** Findings de kernels que no están en ejecución: no cuentan en los de arriba. */
  kernelNotRunning: number;
  /** Escaneo desactivado por su política (§10): sus findings no cuentan. */
  scanDisabled: boolean;
}

/**
 * Árbol de la API → nodos del treeTable. La clave es el id del asset (sirve para conservar qué
 * ramas estaban abiertas al recargar o volver de la ficha).
 */
export function toTreeNodes(
  nodes: readonly AssetTreeSummaryNode[],
  expanded: ReadonlySet<string> = new Set(),
  days: readonly number[] = DEFAULT_EXPIRY_WARNING_DAYS,
): TreeNode<InventoryRow>[] {
  return nodes.map((node) => ({
    key: node.id,
    data: toRow(node, days),
    expanded: expanded.has(node.id),
    leaf: node.children.length === 0,
    children: toTreeNodes(node.children, expanded, days),
  }));
}

export function toRow(
  node: AssetTreeSummaryNode,
  days: readonly number[] = DEFAULT_EXPIRY_WARNING_DAYS,
): InventoryRow {
  const gone = node.status === 'missing' || node.status === 'retired';
  const present = SEVERITY_ORDER.filter((s) => node.openFindings[s] > 0);
  const total = present.reduce((n, s) => n + node.openFindings[s], 0);
  const bySeverity = present.map((s) => `${node.openFindings[s]} ${s}`).join(' · ');
  return {
    id: node.id,
    name: node.name,
    discoveredName: node.discoveredName ?? null,
    type: node.type,
    status: node.status,
    roles: node.roles,
    tags: node.tags,
    projects: node.projects ?? [],
    address: node.address,
    // Desaparecido o retirado: el último estado de ejecución que se vio ya no vale.
    runtimeState: gone ? null : node.runtimeState,
    runtimeDetail: gone ? null : node.runtimeDetail,
    expiry: node.expiresAt ? expiryTag(node.expiresAt, days) : null,
    dnsWarning: gone ? null : (node.dnsWarning ?? null),
    worst: present[0] ?? null,
    fixableCritical: node.fixableFindings.CRITICAL,
    fixableHigh: node.fixableFindings.HIGH,
    findingsSummary: total ? translate('inventory.treeNodes.abiertas_por_severidad', { total, bySeverity }) : '',
    kernelNotRunning: node.kernelNotRunningFindings ?? 0,
    scanDisabled: node.scanDisabled ?? false,
  };
}

/** «3 C · 12 H» con parche, o null si no hay ninguna CRITICAL/HIGH con parche. */
export function fixableLabel(row: InventoryRow): string | null {
  const parts = [
    row.fixableCritical ? `${row.fixableCritical} C` : '',
    row.fixableHigh ? `${row.fixableHigh} H` : '',
  ].filter(Boolean);
  return parts.length ? parts.join(' · ') : null;
}

/**
 * «Sin contar 1.088 de kernels instalados que no están en ejecución»: dnf guarda varios kernels y
 * Trivy cuelga de los antiguos los CVE ya corregidos en el que corre.
 */
export function kernelNotRunningLabel(n: number): string {
  return translate('inventory.treeNodes.sin_contar_de_kernels', { toLocaleString: n.toLocaleString(activeLocale()), hallazgos: n === 1 ? translate('inventory.treeNodes.hallazgo') : translate('inventory.treeNodes.hallazgos') });
}

/** Claves de todos los nodos con hijos (para «Expandir todo»). */
export function branchKeys(nodes: readonly AssetTreeSummaryNode[]): string[] {
  return nodes.flatMap((n) =>
    n.children.length ? [n.id, ...branchKeys(n.children)] : [],
  );
}

export {
  ATTENTIONS,
  certificateExpiring,
  filterTree,
  matchesQuickFilter,
  prefilter,
  quickFilter,
  type Attention,
  type QuickFilter,
} from '@infraward/shared-types';

const ATTENTION_LABELS: Record<Attention, string> = {
  get sudoers() {
    return translate('inventory.treeNodes.sudoers_desactualizado');
  },
  get partial() {
    return translate('inventory.treeNodes.recoleccion_parcial');
  },
  get duplicate() {
    return translate('inventory.treeNodes.duplicados');
  },
  get clone() {
    return translate('inventory.treeNodes.machine_id_clonado');
  },
  get 'cert-expiring'() {
    return translate('inventory.treeNodes.certificados_que_caducan');
  },
  get 'domain-expiring'() {
    return translate('inventory.treeNodes.dominios_que_caducan');
  },
  get 'dns-dangling'() {
    return translate('inventory.treeNodes.registros_dns_colgantes');
  },
  get 'dns-unknown'() {
    return translate('inventory.treeNodes.registros_dns_a_ips');
  },
  get 'ssh-ca'() {
    return translate('inventory.treeNodes.ca_ssh_desactualizada');
  },
  get 'ssh-password'() {
    return translate('inventory.treeNodes.ssh_con_root_o');
  },
};

/** «Proyecto: Homelab · Tipo: Servidor · Pendiente de alta» para el chip del filtro. */
export function quickFilterLabel(f: QuickFilter, projectName?: string): string {
  return [
    f.project ? translate('inventory.treeNodes.proyecto', { projectName: projectName ?? '…' }) : '',
    f.type ? translate('inventory.treeNodes.tipo', { type: ASSET_TYPE_LABELS[f.type] }) : '',
    f.status ? translate('inventory.treeNodes.estado', { status: ASSET_STATUS_LABELS[f.status] }) : '',
    f.attention ? ATTENTION_LABELS[f.attention] : '',
  ]
    .filter(Boolean)
    .join(' · ');
}

/**
 * Etiqueta de una caducidad: «caduca en 12 días» en rojo si caducó o está por debajo del umbral
 * menor, en ámbar por debajo del mayor y en verde si queda tiempo.
 */
export function expiryTag(
  expiresAt: string,
  days: readonly number[] = DEFAULT_EXPIRY_WARNING_DAYS,
  now: number = Date.now(),
): NonNullable<InventoryRow['expiry']> {
  const level = expiryLevel(expiresAt, days, now);
  return {
    label: certificateExpiryLabel(expiresAt, now),
    warn: level !== null,
    severity: level === null ? 'success' : level === 'warning' ? 'warn' : 'danger',
    date: expiresAt,
  };
}

/** «caduca en 12 días», «caduca hoy», «caducó ayer», «caducó hace 3 días». */
export function certificateExpiryLabel(
  expiresAt: string,
  now: number = Date.now(),
): string {
  const diff = Date.parse(expiresAt) - now;
  const days = Math.floor(Math.abs(diff) / 86_400_000);
  if (diff >= 0)
    return days === 0
      ? translate('inventory.treeNodes.caduca_hoy')
      : days === 1
        ? translate('inventory.treeNodes.caduca_manana')
        : translate('inventory.treeNodes.caduca_en_dias', { days });
  return days === 0
    ? translate('inventory.treeNodes.caduco_hoy')
    : days === 1
      ? translate('inventory.treeNodes.caduco_ayer')
      : translate('inventory.treeNodes.caduco_hace_dias', { days });
}

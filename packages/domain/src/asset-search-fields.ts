import type { AssetRuntimeState, AssetType } from '@infraward/shared-types';

/**
 * Lo que la búsqueda del inventario (`ip:`, `estado:`; DESIGN §15) saca de los facts y la
 * conexión de un asset, leído con rutas de JSONB concretas (nunca los facts completos ni las
 * credenciales). Lo comparten el árbol de la API y el filtro por asset de las alertas del worker
 * (DESIGN §10). Todo es JSON libre: se valida aquí.
 */
export interface AssetSearchFieldsRow {
  type: AssetType;
  connection_host: unknown;
  default_ipv4: unknown;
  docker_state: unknown;
  proxmox_status: unknown;
  proxmox_interfaces: unknown;
  proxmox_net0: unknown;
}

/** Las columnas de `AssetSearchFieldsRow` (salvo `type`) para un SELECT sobre `assets a`. */
export const ASSET_SEARCH_FIELDS_SELECT = `
  a.connection->'host' AS connection_host,
  a.facts->'network'->'defaultIpv4' AS default_ipv4,
  a.facts->'docker'->'state' AS docker_state,
  a.facts->'proxmox'->'status' AS proxmox_status,
  a.facts->'proxmox'->'interfaces' AS proxmox_interfaces,
  a.facts->'proxmox'->'config'->'net0' AS proxmox_net0`;

/**
 * IPs para la búsqueda `ip:`: el host de conexión si es una IP, la IPv4 por defecto, las de las
 * interfaces reales de Proxmox y la fija de `net0`.
 */
export function assetSearchIps(row: AssetSearchFieldsRow): string[] {
  if (row.type === 'image') return [];
  const host = str(row.connection_host);
  const ips = [
    host && isIp(host) ? host : null,
    str(row.default_ipv4),
    ...interfaceIpv4s(row.proxmox_interfaces),
    staticIpv4(row.proxmox_net0),
  ];
  return [...new Set(ips.filter((ip): ip is string => !!ip))];
}

/** Estado tal como lo da la fuente: Docker (`running`, `exited`…) o Proxmox (`stopped`…). */
export function assetRuntimeDetail(row: AssetSearchFieldsRow): string | null {
  return str(row.docker_state) ?? str(row.proxmox_status);
}

/** Estado de Docker (`running`, `exited`, `created`…) o de Proxmox (`running`, `stopped`…). */
export function runtimeState(state: string): AssetRuntimeState {
  switch (state.toLowerCase()) {
    case 'running':
      return 'running';
    case 'paused':
    case 'suspended':
      return 'paused';
    // `created`: el contenedor existe pero nunca arrancó (o se recreó sin arrancar).
    case 'stopped':
    case 'exited':
    case 'created':
    case 'dead':
      return 'stopped';
    default:
      return 'other';
  }
}

function isIp(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^[0-9a-f:]+$/i.test(host);
}

const VIRTUAL_IFACE =
  /^(lo|docker\d*|br-|veth|virbr|cni|flannel|cali|tailscale|wg)/;

/** Las IPv4 de las interfaces reales del CT, en orden (sin loopback, puentes de Docker ni veth). */
export function interfaceIpv4s(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const found: string[] = [];
  for (const iface of value) {
    if (!isObject(iface) || VIRTUAL_IFACE.test(str(iface['name']) ?? ''))
      continue;
    const ips = Array.isArray(iface['ipv4']) ? iface['ipv4'] : [];
    for (const ip of ips) {
      const addr = str(ip)?.split('/')[0];
      if (addr && !addr.startsWith('127.')) found.push(addr);
    }
  }
  return found;
}

/** IP fija de `net0` (`…,ip=192.168.1.5/24,…`); `dhcp` no dice nada. */
export function staticIpv4(value: unknown): string | null {
  const match = /(?:^|,)ip=(\d{1,3}(?:\.\d{1,3}){3})(?:\/\d+)?(?:,|$)/.exec(
    str(value) ?? '',
  );
  return match?.[1] ?? null;
}

function str(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

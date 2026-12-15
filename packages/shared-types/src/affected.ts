import type { AssetType } from './assets.js';
import type { Severity } from './findings.js';

/**
 * «¿Estoy afectado?» (issue #5): qué assets tienen un paquete según sus SBOMs guardados, sin
 * esperar a la BD de Trivy. El rango lo da quien busca (o un aviso de OSV); el resultado es
 * **posible**, no confirmado: lo confirma el siguiente escaneo o la re-evaluación con Trivy.
 */
export interface AffectedSearchQuery {
  /** Nombre del paquete o de su paquete de origen (`linux`, `openssl`). */
  package: string;
  /** Familia de la distro (`ubuntu`, `debian`, `alpine`, `rocky`…), como `sboms.os_family`. */
  osFamily?: string;
  /** Versión de la distro (prefijo: `24.04`, `12`). */
  osVersion?: string;
  /** Primera versión afectada (vacío = desde siempre). */
  introduced?: string;
  /** Primera versión corregida. */
  fixed?: string;
  /** Última afectada (si no hay corregida). */
  lastAffected?: string;
}

/**
 * - `affected`: la versión instalada cae en el rango.
 * - `not_affected`: no cae.
 * - `unknown`: no se sabe comparar esas versiones (paquete que no es de distro).
 * - `installed`: sin rango, solo se dice que lo tiene.
 */
export const AFFECTED_STATES = ['affected', 'not_affected', 'unknown', 'installed'] as const;
export type AffectedState = (typeof AFFECTED_STATES)[number];

/** Uso de un paquete del kernel (como en `kernelPackageUse`); null si no es del kernel. */
export type KernelUse = 'running' | 'other' | 'aux' | 'guest';

export interface AffectedSearchItem {
  assetId: string;
  assetName: string;
  assetType: AssetType;
  packageName: string;
  /** Paquete de origen (null si es el mismo). */
  srcName: string | null;
  /** Versión instalada (la del paquete de origen si se conoce, que es la que usan los avisos). */
  version: string;
  ecosystem: string;
  osFamily: string | null;
  osName: string | null;
  state: AffectedState;
  kernel: KernelUse | null;
  /** `uname -r` del asset si `kernel` es `other`. */
  runningKernel: string | null;
}

export interface AffectedSearchResult {
  items: AffectedSearchItem[];
  /** Assets distintos con el paquete, y de ellos dentro del rango. */
  assets: number;
  affectedAssets: number;
  /** Se cortó la lista (`AFFECTED_SEARCH_LIMIT`). */
  truncated: boolean;
}

export const AFFECTED_SEARCH_LIMIT = 2000;

/** Re-escaneo de assets concretos (los del resultado de una búsqueda). */
export interface RescanAssetsRequest {
  assetIds: string[];
}

export const RESCAN_ASSETS_MAX = 500;

// --- Avisos tempranos (vigilancia de feeds) ---

/**
 * - `open`: el aviso de la distro (OSV) dice que la versión instalada está afectada, y Trivy aún
 *   no conoce el CVE.
 * - `confirmed`: Trivy ya lo ve en el asset (hay finding).
 * - `dismissed`: Trivy ya conoce el CVE y no lo ve, o alguien lo descartó a mano.
 * - `expired`: pasaron `EARLY_WARNING_EXPIRY_DAYS` sin que Trivy lo conociera.
 */
export const EARLY_WARNING_STATES = ['open', 'confirmed', 'dismissed', 'expired'] as const;
export type EarlyWarningState = (typeof EARLY_WARNING_STATES)[number];

export const EARLY_WARNING_EXPIRY_DAYS = 14;

export interface EarlyWarning {
  id: string;
  assetId: string;
  assetName: string;
  assetType: AssetType;
  vulnerabilityId: string;
  /** Aviso de origen (`UBUNTU-CVE-…`, `DEBIAN-CVE-…`, `DSA-…`, `ALPINE-CVE-…`). */
  advisoryId: string;
  /** Ecosistema de OSV (`Ubuntu:24.04:LTS`, `Debian:12`…). */
  osvEcosystem: string;
  packageName: string;
  installedVersion: string;
  /** Versión que lo corrige según el aviso (null si aún no hay). */
  fixedVersion: string | null;
  severity: Severity | null;
  summary: string | null;
  state: EarlyWarningState;
  /** Por qué se cerró (texto para mostrar). */
  resolution: string | null;
  detectedAt: string;
  resolvedAt: string | null;
}

export interface EarlyWarningPage {
  items: EarlyWarning[];
  total: number;
}

export interface EarlyWarningQuery {
  state?: EarlyWarningState;
  assetId?: string;
  limit?: number;
  offset?: number;
}

/** Filtro de la vigilancia (Ajustes › Vulnerabilidades); se guarda en `app_settings.cve_watch`. */
export interface CveWatchSettings {
  enabled: boolean;
  /** Severidad mínima del aviso (los sin severidad pasan si `includeUnrated`). */
  minSeverity: Severity;
  includeUnrated: boolean;
  /** Solo los que ya están en CISA KEV. */
  kevOnly: boolean;
}

export const DEFAULT_CVE_WATCH_SETTINGS: CveWatchSettings = {
  enabled: true,
  minSeverity: 'HIGH',
  includeUnrated: false,
  kevOnly: false,
};

/** Datos de `cve.watch` (vacío: la periódica). */
export interface CveWatchJobData {
  /** Qué lo pidió (para el log). */
  reason?: string;
}

export interface CveWatchJobResult {
  /** Ecosistemas de OSV revisados (los de las distros del inventario). */
  ecosystems: string[];
  /** Avisos nuevos o modificados leídos. */
  advisories: number;
  /** Avisos tempranos nuevos. */
  created: number;
  confirmed: number;
  dismissed: number;
  expired: number;
  /** Fallos por ecosistema (el job no falla por uno). */
  errors: string[];
}

export const CVE_WATCH_ID = 'cve-watch';

/** Estado de la vigilancia en cada carpeta de OSV (`Debian`, `Ubuntu`…). */
export interface CveWatchFeedStatus {
  ecosystem: string;
  /** Fecha de modificación del aviso más reciente ya leído. */
  cursor: string | null;
  checkedAt: string | null;
  lastError: string | null;
  lastErrorAt: string | null;
}

/**
 * Ecosistema de OSV que corresponde a la distro de un SBOM (`os_family`, `os_name`), o null si
 * OSV no la publica en un formato que se sepa cruzar.
 */
export function osvEcosystemFor(osFamily: string | null, osName: string | null): string | null {
  const family = osFamily?.toLowerCase().trim();
  const version = osName?.trim() ?? '';
  if (!family || !version) return null;
  const major = version.split('.')[0];
  switch (family) {
    case 'debian':
      return /^\d+$/.test(major) ? `Debian:${major}` : null;
    case 'ubuntu': {
      const m = /^(\d{2}\.\d{2})/.exec(version);
      return m ? `Ubuntu:${m[1]}` : null;
    }
    case 'alpine': {
      const m = /^(\d+\.\d+)/.exec(version);
      return m ? `Alpine:v${m[1]}` : null;
    }
    case 'rocky':
      return /^\d+$/.test(major) ? `Rocky Linux:${major}` : null;
    case 'alma':
    case 'almalinux':
      return /^\d+$/.test(major) ? `AlmaLinux:${major}` : null;
    default:
      return null;
  }
}

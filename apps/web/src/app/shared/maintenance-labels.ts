import { translate } from '@jsverse/transloco';
import {
  SCAN_EXCLUDABLE_TYPE_LABELS,
  scanExclusionText,
  type InventoryRuleField,
  type ScanExclusions,
  type InventoryPolicySource,
  type NotificationKind,
  type SnapshotChangeKind,
  type SnapshotSource,
} from '@infraward/shared-types';
import type { TagSeverity } from './labels';

// Textos de la política de inventario, los snapshots y las notificaciones (DESIGN §10).

export const POLICY_FIELD_LABELS: Record<InventoryRuleField, string> = {
  get reconcileIntervalMinutes() {
    return translate('shared.maintenanceLabels.reconciliacion');
  },
  get scanEnabled() {
    return translate('shared.maintenanceLabels.escaneo_de_vulnerabilidades');
  },
  get scanPeriodic() {
    return translate('shared.maintenanceLabels.escaneo_automatico');
  },
  get authAlerts() {
    return translate('shared.maintenanceLabels.avisos_de_accesos');
  },
  get scanExclusions() {
    return translate('shared.maintenanceLabels.excluido_del_escaneo');
  },
};

/** «cada 6 h», «cada 90 min», «cada 2 días», «nunca». */
export function formatInterval(minutes: number | null | undefined): string {
  if (minutes === null || minutes === undefined) return translate('shared.maintenanceLabels.heredado');
  if (minutes <= 0) return translate('shared.maintenanceLabels.nunca');
  if (minutes % 1440 === 0) {
    const days = minutes / 1440;
    return translate('shared.maintenanceLabels.cada', { days, as: days === 1 ? translate('shared.maintenanceLabels.dia') : translate('shared.maintenanceLabels.dias') });
  }
  if (minutes % 60 === 0) return translate('shared.maintenanceLabels.cada_h', { minutes: minutes / 60 });
  return translate('shared.maintenanceLabels.cada_min', { minutes });
}

/** «imágenes de contenedor · bitnami/* · 2 assets», o «nada». */
export function scanExclusionsSummary(ex: ScanExclusions | null | undefined): string {
  const parts = [
    ...(ex?.types ?? []).map((t) => SCAN_EXCLUDABLE_TYPE_LABELS[t]),
    ...(ex?.namePatterns ?? []),
    ...(ex?.assetIds?.length
      ? [`${ex.assetIds.length} ${ex.assetIds.length === 1 ? translate('shared.maintenanceLabels.asset') : translate('shared.maintenanceLabels.assets')}`]
      : []),
  ];
  return parts.length ? parts.join(' · ') : translate('shared.maintenanceLabels.nada');
}

/** Valor de un campo para mostrarlo. */
export function policyValueLabel(
  field: InventoryRuleField,
  value: number | boolean | ScanExclusions | null | undefined,
): string {
  if (field === 'scanExclusions')
    return scanExclusionsSummary(value as ScanExclusions | null | undefined);
  if (value === null || value === undefined) return translate('shared.maintenanceLabels.heredado');
  if (field === 'reconcileIntervalMinutes')
    return formatInterval(value as number);
  if (field === 'scanEnabled') return value ? translate('shared.maintenanceLabels.activado') : translate('shared.maintenanceLabels.desactivado');
  return value ? translate('shared.maintenanceLabels.si') : translate('shared.maintenanceLabels.solo_bajo_demanda');
}

/**
 * «propia», «heredada de pve», «por la etiqueta prod», «por el proyecto Homelab», «de quienes
 * la usan», «global».
 */
export function policySourceLabel(source: InventoryPolicySource): string {
  switch (source.kind) {
    case 'own':
      return translate('shared.maintenanceLabels.propia');
    case 'inherited':
      return translate('shared.maintenanceLabels.heredada_de', { superior: source.assetName ?? translate('shared.maintenanceLabels.un_nodo_superior') });
    case 'tag':
      return translate('shared.maintenanceLabels.por_la_etiqueta', { tag: source.tag });
    case 'project':
      return translate('shared.maintenanceLabels.por_el_proyecto', { asset: source.projectName ?? translate('shared.maintenanceLabels.del_asset') });
    case 'holders':
      return translate('shared.maintenanceLabels.de_los_hosts_y');
    case 'global':
      return 'global';
    case 'excluded':
      return translate('shared.maintenanceLabels.excluido_por', { scanExclusionText: scanExclusionText(source) });
  }
}

export const SNAPSHOT_SOURCE_LABELS: Record<SnapshotSource, string> = {
  get collect() {
    return translate('shared.maintenanceLabels.recoleccion');
  },
  get discover() {
    return translate('shared.maintenanceLabels.descubrimiento');
  },
};

export const CHANGE_KIND_LABELS: Record<SnapshotChangeKind, string> = {
  get added() {
    return translate('shared.maintenanceLabels.anadido');
  },
  get removed() {
    return translate('shared.maintenanceLabels.quitado');
  },
  get changed() {
    return translate('shared.maintenanceLabels.cambiado');
  },
};

export const CHANGE_KIND_SEVERITY: Record<SnapshotChangeKind, TagSeverity> = {
  added: 'success',
  removed: 'danger',
  changed: 'info',
};

/** Secciones de primer nivel de los facts. */
export const SNAPSHOT_SECTION_LABELS: Record<string, string> = {
  get roles() {
    return translate('shared.maintenanceLabels.roles');
  },
  get os() {
    return translate('shared.maintenanceLabels.sistema_operativo');
  },
  get hardware() {
    return translate('shared.maintenanceLabels.hardware');
  },
  get mounts() {
    return translate('shared.maintenanceLabels.montajes');
  },
  get network() {
    return translate('shared.maintenanceLabels.red');
  },
  get packages() {
    return translate('shared.maintenanceLabels.paquetes');
  },
  get services() {
    return translate('shared.maintenanceLabels.servicios');
  },
  get ports() {
    return translate('shared.maintenanceLabels.puertos');
  },
  get detected() {
    return translate('shared.maintenanceLabels.deteccion');
  },
  get infraward() {
    return translate('shared.maintenanceLabels.recoleccion');
  },
  machineId: 'machine-id',
  proxmox: 'Proxmox',
  docker: 'Docker',
  plesk: 'Plesk',
  get certificate() {
    return translate('shared.maintenanceLabels.certificado');
  },
  get image() {
    return translate('shared.maintenanceLabels.imagen');
  },
};

export function sectionLabel(section: string): string {
  return SNAPSHOT_SECTION_LABELS[section] ?? section;
}

/** Qué es cada tipo de notificación (filtro de los canales de alertas). */
export const NOTIFICATION_KIND_LABELS: Record<NotificationKind, string> = {
  get asset_created() {
    return translate('shared.maintenanceLabels.assets_nuevos');
  },
  get asset_missing() {
    return translate('shared.maintenanceLabels.assets_desaparecidos');
  },
  get asset_reactivated() {
    return translate('shared.maintenanceLabels.assets_que_reaparecen');
  },
  get asset_retired() {
    return translate('shared.maintenanceLabels.assets_retirados');
  },
  get reconcile_failed() {
    return translate('shared.maintenanceLabels.fallos_de_la_reconciliacion');
  },
  get expiry_warning() {
    return translate('shared.maintenanceLabels.caducidad_de_dominios_y');
  },
  get dns_dangling() {
    return translate('shared.maintenanceLabels.registros_dns_colgantes');
  },
  get vulnerability_kev() {
    return translate('shared.maintenanceLabels.cve_criticos_en_kev');
  },
  get vault_revealed() {
    return translate('shared.maintenanceLabels.credencial_revelada_solo_admins');
  },
  get finding_acceptance_expired() {
    return translate('shared.maintenanceLabels.riesgo_aceptado_caducado');
  },
  get connection_suggested() {
    return translate('shared.maintenanceLabels.direccion_nueva_sugerida');
  },
  get vulnerability_early_warning() {
    return translate('shared.maintenanceLabels.aviso_temprano_de_cve');
  },
  get auth_alert() {
    return translate('shared.maintenanceLabels.acceso_sospechoso');
  },
};

export const NOTIFICATION_ICONS: Record<NotificationKind, string> = {
  asset_created: 'bi-plus-circle',
  asset_missing: 'bi-question-circle',
  asset_reactivated: 'bi-arrow-counterclockwise',
  asset_retired: 'bi-archive',
  reconcile_failed: 'bi-exclamation-triangle',
  expiry_warning: 'bi-calendar-x',
  dns_dangling: 'bi-signpost-split',
  vulnerability_kev: 'bi-shield-fill-exclamation',
  vault_revealed: 'bi-safe2',
  finding_acceptance_expired: 'bi-hourglass-bottom',
  connection_suggested: 'bi-signpost-split',
  vulnerability_early_warning: 'bi-binoculars',
  auth_alert: 'bi-person-exclamation',
};

export const NOTIFICATION_SEVERITY: Record<NotificationKind, TagSeverity> = {
  asset_created: 'success',
  asset_missing: 'warn',
  asset_reactivated: 'info',
  asset_retired: 'secondary',
  reconcile_failed: 'danger',
  expiry_warning: 'warn',
  dns_dangling: 'danger',
  vulnerability_kev: 'danger',
  vault_revealed: 'warn',
  finding_acceptance_expired: 'warn',
  connection_suggested: 'warn',
  vulnerability_early_warning: 'danger',
  auth_alert: 'danger',
};

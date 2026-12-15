import { translate } from '@jsverse/transloco';
import type {
  AssetRelationType,
  AssetRuntimeState,
  AssetStatus,
  AssetType,
  JobName,
  JobRunOrigin,
  JobRunParent,
  JobRunState,
  ServiceCutReason,
  ServicePathStatus,
  ServiceResolverKind,
  Severity,
} from '@infraward/shared-types';

/** Severidad visual de `p-tag`. */
export type TagSeverity =
  | 'success'
  | 'secondary'
  | 'info'
  | 'warn'
  | 'danger'
  | 'contrast';

export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  get server() {
    return translate('shared.labels.servidor');
  },
  vm: 'VM',
  get lxc() {
    return translate('shared.labels.ct_lxc');
  },
  get container() {
    return translate('shared.labels.contenedor');
  },
  get domain() {
    return translate('shared.labels.dominio');
  },
  get dns_record() {
    return translate('shared.labels.registro_dns');
  },
  get database() {
    return translate('shared.labels.base_de_datos');
  },
  get image() {
    return translate('shared.labels.imagen');
  },
  get volume() {
    return translate('shared.labels.volumen');
  },
  get network() {
    return translate('shared.labels.red');
  },
  get subscription() {
    return translate('shared.labels.suscripcion');
  },
  get certificate() {
    return translate('shared.labels.certificado');
  },
  get dns_provider() {
    return translate('shared.labels.conector_de_dominios');
  },
};

/** Iconos de Bootstrap Icons (`bi bi-…`). */
export const ASSET_TYPE_ICONS: Record<AssetType, string> = {
  server: 'bi-hdd-rack',
  vm: 'bi-pc-display',
  lxc: 'bi-box',
  container: 'bi-box-seam',
  domain: 'bi-globe2',
  dns_record: 'bi-signpost-split',
  database: 'bi-database',
  image: 'bi-layers',
  volume: 'bi-device-hdd',
  network: 'bi-diagram-2',
  subscription: 'bi-person-badge',
  certificate: 'bi-patch-check',
  dns_provider: 'bi-cloud',
};

export const ASSET_STATUS_LABELS: Record<AssetStatus, string> = {
  get pending_enrollment() {
    return translate('shared.labels.pendiente_de_alta');
  },
  get active() {
    return translate('shared.labels.activo');
  },
  get missing() {
    return translate('shared.labels.desaparecido');
  },
  get retired() {
    return translate('shared.labels.retirado');
  },
};

export const ASSET_STATUS_SEVERITY: Record<AssetStatus, TagSeverity> = {
  pending_enrollment: 'info',
  active: 'success',
  missing: 'warn',
  retired: 'secondary',
};

/** Estado de ejecución (Docker o Proxmox), distinto del estado de inventario. */
export const RUNTIME_LABELS: Record<AssetRuntimeState, string> = {
  get running() {
    return translate('shared.labels.en_marcha');
  },
  get stopped() {
    return translate('shared.labels.parado');
  },
  get paused() {
    return translate('shared.labels.pausado');
  },
  get other() {
    return translate('shared.labels.otro');
  },
};

export const RUNTIME_SEVERITY: Record<AssetRuntimeState, TagSeverity> = {
  running: 'success',
  stopped: 'secondary',
  paused: 'warn',
  other: 'info',
};

export const RUNTIME_ICONS: Record<AssetRuntimeState, string> = {
  running: 'bi-play-circle',
  stopped: 'bi-stop-circle',
  paused: 'bi-pause-circle',
  other: 'bi-question-circle',
};

export const RELATION_LABELS: Record<AssetRelationType, string> = {
  get contains() {
    return translate('shared.labels.contiene');
  },
  get resolves_to() {
    return translate('shared.labels.resuelve_a');
  },
  get depends_on() {
    return translate('shared.labels.depende_de');
  },
  get instance_of() {
    return translate('shared.labels.instancia_de');
  },
  get mounts() {
    return translate('shared.labels.monta');
  },
  get attached_to() {
    return translate('shared.labels.conectado_a');
  },
  get stores() {
    return translate('shared.labels.tiene_la_imagen');
  },
  get secured_by() {
    return translate('shared.labels.usa_el_certificado');
  },
  get served_by() {
    return translate('shared.labels.servido_por');
  },
  get routes_to() {
    return translate('shared.labels.envia_a');
  },
};

/** Relación leída desde el destino (`incoming`). */
export const RELATION_INCOMING_LABELS: Record<AssetRelationType, string> = {
  get contains() {
    return translate('shared.labels.contenido_en');
  },
  get resolves_to() {
    return translate('shared.labels.apuntado_por');
  },
  get depends_on() {
    return translate('shared.labels.requerido_por');
  },
  get instance_of() {
    return translate('shared.labels.imagen_de');
  },
  get mounts() {
    return translate('shared.labels.montado_por');
  },
  get attached_to() {
    return translate('shared.labels.red_de');
  },
  get stores() {
    return translate('shared.labels.esta_en');
  },
  get secured_by() {
    return translate('shared.labels.certificado_de');
  },
  get served_by() {
    return translate('shared.labels.sirve');
  },
  get routes_to() {
    return translate('shared.labels.recibe_de');
  },
};

export const SEVERITY_ORDER: readonly Severity[] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'UNKNOWN',
];

export const SEVERITY_TAG: Record<Severity, TagSeverity> = {
  CRITICAL: 'danger',
  HIGH: 'warn',
  MEDIUM: 'info',
  LOW: 'secondary',
  UNKNOWN: 'contrast',
};

export const JOB_LABELS: Record<JobName, string> = {
  get ping() {
    return translate('shared.labels.prueba_ping');
  },
  get 'enrollment.verify'() {
    return translate('shared.labels.verificacion_de_alta');
  },
  get 'connection.verify'() {
    return translate('shared.labels.comprobacion_de_direccion');
  },
  get 'asset.collect'() {
    return translate('shared.labels.recoleccion');
  },
  get 'asset.discover'() {
    return translate('shared.labels.descubrimiento');
  },
  get 'image.scan'() {
    return translate('shared.labels.escaneo_de_vulnerabilidades');
  },
  get 'host.scan'() {
    return translate('shared.labels.sbom_del_sistema');
  },
  get 'sbom.reevaluate'() {
    return translate('shared.labels.re_evaluacion_de_sboms');
  },
  get 'vulnerability.lookup'() {
    return translate('shared.labels.consulta_de_un_cve');
  },
  get 'inventory.reconcile'() {
    return translate('shared.labels.reconciliacion');
  },
  get 'domains.test'() {
    return translate('shared.labels.prueba_de_conector');
  },
  get 'domains.sync'() {
    return translate('shared.labels.sincronizacion_de_dominios');
  },
  get 'services.link'() {
    return translate('shared.labels.caminos_de_los_dominios');
  },
  get 'assets.bulk'() {
    return translate('shared.labels.operacion_en_lote');
  },
  get 'vulnerability.intel'() {
    return translate('shared.labels.descarga_de_kev_y');
  },
  get 'findings.prioritize'() {
    return translate('shared.labels.prioridad_de_las_vulnerabilidades');
  },
  get 'metrics.sample'() {
    return translate('shared.labels.muestra_diaria_de_metricas');
  },
  get 'alert.deliver'() {
    return translate('shared.labels.envio_de_una_alerta');
  },
  get 'alert.test'() {
    return translate('shared.labels.prueba_de_un_canal');
  },
  get 'cve.watch'() {
    return translate('shared.labels.vigilancia_de_cves_nuevos');
  },
};

export const JOB_ICONS: Record<JobName, string> = {
  ping: 'bi-broadcast',
  'enrollment.verify': 'bi-key',
  'connection.verify': 'bi-signpost-split',
  'asset.collect': 'bi-cloud-download',
  'asset.discover': 'bi-diagram-3',
  'image.scan': 'bi-shield-check',
  'host.scan': 'bi-box-seam',
  'sbom.reevaluate': 'bi-arrow-repeat',
  'vulnerability.lookup': 'bi-search',
  'inventory.reconcile': 'bi-arrow-clockwise',
  'domains.test': 'bi-plug',
  'domains.sync': 'bi-globe2',
  'services.link': 'bi-signpost-split',
  'assets.bulk': 'bi-ui-checks',
  'vulnerability.intel': 'bi-cloud-arrow-down',
  'findings.prioritize': 'bi-sort-down',
  'metrics.sample': 'bi-graph-up',
  'alert.deliver': 'bi-send',
  'alert.test': 'bi-send-check',
  'cve.watch': 'bi-binoculars',
};

export const JOB_STATE_LABELS: Record<JobRunState, string> = {
  get queued() {
    return translate('shared.labels.en_cola');
  },
  get active() {
    return translate('shared.labels.en_curso');
  },
  get completed() {
    return translate('shared.labels.terminado');
  },
  get failed() {
    return translate('shared.labels.fallido');
  },
};

export const JOB_STATE_SEVERITY: Record<JobRunState, TagSeverity> = {
  queued: 'secondary',
  active: 'info',
  completed: 'success',
  failed: 'danger',
};

/** De dónde viene una ejecución (Actividad). */
export const JOB_ORIGIN_LABELS: Record<JobRunOrigin, string> = {
  get bulk() {
    return translate('shared.labels.en_lote');
  },
  get chain() {
    return translate('shared.labels.encadenada');
  },
  get manual() {
    return translate('shared.labels.manual');
  },
  get schedule() {
    return translate('shared.labels.programada');
  },
  get enrollment() {
    return translate('shared.labels.alta');
  },
};

export const JOB_ORIGIN_ICONS: Record<JobRunOrigin, string> = {
  bulk: 'bi-ui-checks',
  chain: 'bi-diagram-2',
  manual: 'bi-person',
  schedule: 'bi-clock-history',
  enrollment: 'bi-box-arrow-in-down',
};

export const JOB_ORIGIN_HINTS: Record<JobRunOrigin, string> = {
  get bulk() {
    return translate('shared.labels.la_lanzo_una_operacion');
  },
  get chain() {
    return translate('shared.labels.la_encolo_otra_tarea');
  },
  get manual() {
    return translate('shared.labels.pedida_desde_la_web');
  },
  get schedule() {
    return translate('shared.labels.la_lanzo_la_comprobacion');
  },
  get enrollment() {
    return translate('shared.labels.la_lanzo_el_alta');
  },
};

/** «Recolectar · 12 assets» del resumen de un lote (sin omitidos, tareas ni quién lo lanzó). */
export function bulkSummary(message: string | null | undefined): string | null {
  if (!message) return null;
  return message.split(' · ').slice(0, 2).join(' · ');
}

/** La tarea de la que cuelga una ejecución: «Recolección de pve1» o el resumen del lote. */
export function parentLabel(parent: JobRunParent): string {
  if (parent.name === 'assets.bulk')
    return bulkSummary(parent.message) ?? JOB_LABELS['assets.bulk'];
  const label = JOB_LABELS[parent.name] ?? parent.name;
  return parent.assetName ? translate('shared.labels.de', { label, assetName: parent.assetName }) : label;
}

/** «850 ms», «12 s», «3 min 05 s», «1 h 02 min»; «—» sin duración. */
export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0)
    return '—';
  if (ms < 1000) return translate('shared.labels.ms', { round: Math.round(ms) });
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return translate('shared.labels.min_s', { m, String: String(s % 60).padStart(2, '0') });
  return translate('shared.labels.h_min', { floor: Math.floor(m / 60), String: String(m % 60).padStart(2, '0') });
}

/** Una ejecución sigue pendiente (en cola o en curso). */
export function isRunning(run: { state: JobRunState }): boolean {
  return run.state === 'queued' || run.state === 'active';
}

/** Qué ha dado cada salto del camino de un dominio (QoL-5b). */
export const SERVICE_RESOLVER_LABELS: Record<ServiceResolverKind, string> = {
  dns: 'DNS',
  get tunnel() {
    return translate('shared.labels.tunel_de_cloudflare');
  },
  get nat() {
    return translate('shared.labels.reenvio_nat');
  },
  get 'docker-proxy'() {
    return translate('shared.labels.puerto_publicado_docker');
  },
  traefik: 'Traefik',
  caddy: 'Caddy',
  nginx: 'nginx',
  get npm() {
    return translate('shared.labels.nginx_proxy_manager');
  },
  get listener() {
    return translate('shared.labels.proceso_en_escucha');
  },
  get manual() {
    return translate('shared.labels.fijado_a_mano');
  },
};

export const SERVICE_RESOLVER_ICONS: Record<ServiceResolverKind, string> = {
  dns: 'bi-signpost',
  tunnel: 'bi-cloud-arrow-down',
  nat: 'bi-router',
  'docker-proxy': 'bi-box-arrow-in-right',
  traefik: 'bi-shuffle',
  caddy: 'bi-shuffle',
  nginx: 'bi-shuffle',
  npm: 'bi-shuffle',
  listener: 'bi-ear',
  manual: 'bi-pin-angle',
};

/** Por qué se corta el camino de un dominio. */
export const SERVICE_CUT_TEXT: Record<ServiceCutReason, string> = {
  get no_target() {
    return translate('shared.labels.el_registro_no_apunta');
  },
  get no_listener() {
    return translate('shared.labels.no_se_ve_nada');
  },
  get no_route_for_host() {
    return translate('shared.labels.el_proxy_no_tiene');
  },
  get unknown_upstream() {
    return translate('shared.labels.el_proxy_envia_a');
  },
  get proxy_unreadable() {
    return translate('shared.labels.no_se_pudo_leer');
  },
  get proxy_no_routes() {
    return translate('shared.labels.llega_a_un_proxy');
  },
  get tunnel_unknown() {
    return translate('shared.labels.apunta_a_un_tunel');
  },
  get tunnel_no_config() {
    return translate('shared.labels.el_tunel_se_gestiona');
  },
  get no_cloudflared() {
    return translate('shared.labels.no_hay_ningun_cloudflared');
  },
  get max_hops() {
    return translate('shared.labels.el_camino_tiene_demasiados');
  },
  get cycle() {
    return translate('shared.labels.el_camino_vuelve_sobre');
  },
};

export const SERVICE_STATUS_LABELS: Record<ServicePathStatus, string> = {
  get complete() {
    return translate('shared.labels.completo');
  },
  get partial() {
    return translate('shared.labels.cortado');
  },
  get manual() {
    return translate('shared.labels.fijado_a_mano');
  },
  get none() {
    return translate('shared.labels.sin_destino');
  },
};

export const SERVICE_STATUS_SEVERITY: Record<ServicePathStatus, TagSeverity> = {
  complete: 'success',
  partial: 'warn',
  manual: 'info',
  none: 'secondary',
};

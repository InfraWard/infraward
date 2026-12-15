import { translate } from '@jsverse/transloco';
import type {
  EnrollmentJobProgress,
  EnrollmentPhase,
  JobName,
} from '@infraward/shared-types';
import type { TagSeverity } from '../../shared/labels';

/** Pasos del stepper (DESIGN §7). */
export const ENROLL_STEPS = [
  'Comando generado',
  'Esperando clave',
  'Conectando',
  'Escaneando',
  'Listo',
] as const;

/** Paso activo (1..5) según la fase; un fallo se queda en «Conectando». */
export function stepOf(phase: EnrollmentPhase): number {
  switch (phase) {
    case 'waiting':
      return 2;
    case 'connecting':
    case 'failed':
      return 3;
    case 'scanning':
      return 4;
    case 'ready':
      return 5;
    case 'cancelled':
      return 1;
  }
}

export const JOB_LABELS: Record<JobName, string> = {
  get ping() {
    return translate('enrollment.steps.ping');
  },
  get 'enrollment.verify'() {
    return translate('enrollment.steps.verificacion_ssh');
  },
  get 'connection.verify'() {
    return translate('enrollment.steps.comprobacion_de_direccion');
  },
  get 'asset.collect'() {
    return translate('enrollment.steps.recoleccion');
  },
  get 'asset.discover'() {
    return translate('enrollment.steps.descubrimiento');
  },
  get 'image.scan'() {
    return translate('enrollment.steps.escaneo_de_imagen');
  },
  get 'host.scan'() {
    return translate('enrollment.steps.sbom_del_sistema');
  },
  get 'sbom.reevaluate'() {
    return translate('enrollment.steps.re_evaluacion_de_sboms');
  },
  get 'vulnerability.lookup'() {
    return translate('enrollment.steps.consulta_de_un_cve');
  },
  get 'inventory.reconcile'() {
    return translate('enrollment.steps.reconciliacion');
  },
  get 'domains.test'() {
    return translate('enrollment.steps.prueba_de_conector');
  },
  get 'domains.sync'() {
    return translate('enrollment.steps.sincronizacion_de_dominios');
  },
  get 'services.link'() {
    return translate('enrollment.steps.caminos_de_los_dominios');
  },
  get 'assets.bulk'() {
    return translate('enrollment.steps.operacion_en_lote');
  },
  get 'vulnerability.intel'() {
    return translate('enrollment.steps.descarga_de_kev_y');
  },
  get 'findings.prioritize'() {
    return translate('enrollment.steps.prioridad_de_las_vulnerabilidades');
  },
  get 'metrics.sample'() {
    return translate('enrollment.steps.muestra_diaria_de_metricas');
  },
  get 'alert.deliver'() {
    return translate('enrollment.steps.envio_de_una_alerta');
  },
  get 'alert.test'() {
    return translate('enrollment.steps.prueba_de_un_canal');
  },
  get 'cve.watch'() {
    return translate('enrollment.steps.vigilancia_de_cves_nuevos');
  },
};

export const JOB_STATE_LABELS: Record<EnrollmentJobProgress['state'], string> =
  {
    get waiting() {
    return translate('enrollment.steps.en_cola');
  },
    get delayed() {
    return translate('enrollment.steps.en_cola');
  },
    get prioritized() {
    return translate('enrollment.steps.en_cola');
  },
    get 'waiting-children'() {
    return translate('enrollment.steps.en_cola');
  },
    get active() {
    return translate('enrollment.steps.en_curso');
  },
    get completed() {
    return translate('enrollment.steps.hecho');
  },
    get failed() {
    return translate('enrollment.steps.fallo');
  },
    get unknown() {
    return translate('enrollment.steps.caducado');
  },
  };

export const JOB_STATE_SEVERITY: Record<
  EnrollmentJobProgress['state'],
  TagSeverity
> = {
  waiting: 'secondary',
  delayed: 'secondary',
  prioritized: 'secondary',
  'waiting-children': 'secondary',
  active: 'info',
  completed: 'success',
  failed: 'danger',
  unknown: 'secondary',
};

export interface JobGroup {
  name: JobName;
  label: string;
  total: number;
  done: number;
  failed: number;
  /** Job en curso del grupo con su último mensaje, si lo hay. */
  active: EnrollmentJobProgress | null;
}

/** Jobs agrupados por tipo para el paso «Escaneando»: «Recolección 2/3», etc. */
export function groupJobs(jobs: readonly EnrollmentJobProgress[]): JobGroup[] {
  const groups = new Map<JobName, JobGroup>();
  for (const job of jobs) {
    const g = groups.get(job.name) ?? {
      name: job.name,
      label: JOB_LABELS[job.name],
      total: 0,
      done: 0,
      failed: 0,
      active: null,
    };
    g.total++;
    if (job.state === 'completed' || job.state === 'unknown') g.done++;
    if (job.state === 'failed') g.failed++;
    if (job.state === 'active' && !g.active) g.active = job;
    groups.set(job.name, g);
  }
  return [...groups.values()];
}

/** Errores de los jobs encadenados (el alta sigue siendo válida, pero conviene verlos). */
export function chainFailures(
  jobs: readonly EnrollmentJobProgress[],
): string[] {
  return jobs
    .filter((j) => j.name !== 'enrollment.verify' && j.state === 'failed')
    .map((j) => `${JOB_LABELS[j.name]}: ${j.failedReason ?? translate('enrollment.steps.failed')}`);
}

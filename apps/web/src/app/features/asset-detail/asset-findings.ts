import { activeLocale } from '../../core/i18n/i18n';
import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, computed, inject, input, LOCALE_ID, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import {
  FINDING_STATUSES,
  SEVERITIES,
  type ContainerImageSummary,
  type SbomSummary,
  type FindingAcceptance,
  type FindingListQuery,
  type FindingStatus,
  type NoiseReason,
  type PriorityBand,
  type Severity,
  type VulnerabilityGroup,
  HIDDEN_REASON_LABELS,
  NOISE_REASONS,
  PRIORITY_BAND_LABELS,
  PRIORITY_BANDS,
} from '@infraward/shared-types';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CheckboxModule } from '@openng/optimus-ui/checkbox';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TableModule } from '@openng/optimus-ui/table';
import { TagModule } from '@openng/optimus-ui/tag';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import { acceptanceText } from '../../shared/accept-risk-dialog';
import type { TableLazyLoadEvent } from '@openng/optimus-ui/types/table';
import { FindingsApi } from '../../core/api/findings-api';
import { SEVERITY_TAG, type TagSeverity } from '../../shared/labels';
import { PriorityReasons, PriorityScore } from '../../shared/priority';
import {
  filterFromParams,
  paramsFromFilter,
} from '../vulnerabilities/vulnerability-filter';
import type { VulnerabilityOrigin } from '../vulnerabilities/vulnerability-view';

export const FINDINGS_PAGE = 25;

/** «Urgente», «Alta o más»…, y «Todas». */
export const PRIORITY_OPTIONS: { label: string; value: PriorityBand | null }[] = [
  { get label() {
    return translate('assetDetail.findings.todas');
  }, value: null },
  ...[...PRIORITY_BANDS]
    .reverse()
    .map((b) => ({
      label: b === 'urgent' ? PRIORITY_BAND_LABELS[b] : translate('assetDetail.findings.o_mas', { b: PRIORITY_BAND_LABELS[b] }),
      value: b,
    })),
];

/**
 * Filtro de las listas de vulnerabilidades (la global y la del asset). Por defecto, la vista
 * principal (DESIGN §9): abiertas con prioridad media o más, por prioridad.
 */
export interface FindingsFilter {
  status: FindingStatus | null;
  minSeverity: Severity | null;
  fixable: boolean;
  minPriority: PriorityBand | null;
  kev: boolean;
  /** EPSS mínimo (0–1). */
  minEpss: number | null;
  /** Expuestas: puerto fuera de loopback, contenedor publicado o nombre público. */
  exposed: boolean;
}

export const DEFAULT_FINDINGS_FILTER: FindingsFilter = {
  status: 'open',
  minSeverity: null,
  fixable: false,
  minPriority: 'medium',
  kev: false,
  minEpss: null,
  exposed: false,
};

/** Sin filtros de prioridad, severidad, parche ni explotación («ver todas»); el estado se conserva. */
export function showAll(filter: FindingsFilter): FindingsFilter {
  return {
    ...filter,
    minSeverity: null,
    fixable: false,
    minPriority: null,
    kev: false,
    minEpss: null,
    exposed: false,
  };
}

/** ¿Deja algo fuera por prioridad, severidad, parche o explotación? */
export function isFiltered(filter: FindingsFilter): boolean {
  return (
    filter.minPriority !== null ||
    filter.minSeverity !== null ||
    filter.fixable ||
    filter.kev ||
    filter.minEpss !== null ||
    filter.exposed
  );
}

export function toQuery(
  filter: FindingsFilter,
  page: { offset: number; limit: number },
): FindingListQuery {
  return {
    ...(filter.status ? { status: filter.status } : {}),
    ...(filter.minSeverity ? { minSeverity: filter.minSeverity } : {}),
    ...(filter.fixable ? { fixable: true } : {}),
    ...(filter.minPriority ? { minPriority: filter.minPriority } : {}),
    ...(filter.kev ? { kev: true } : {}),
    ...(filter.minEpss !== null ? { minEpss: filter.minEpss } : {}),
    ...(filter.exposed ? { exposure: 'any' as const } : {}),
    limit: page.limit,
    offset: page.offset,
  };
}

const STATUS_LABELS: Record<FindingStatus, string> = {
  get open() {
    return translate('assetDetail.findings.abierto');
  },
  get fixed() {
    return translate('assetDetail.findings.corregido');
  },
  get accepted() {
    return translate('assetDetail.findings.aceptado');
  },
};

const SCAN_STATUS_LABELS: Record<ContainerImageSummary['scanStatus'], string> =
  {
    get pending() {
    return translate('assetDetail.findings.pendiente_de_escaneo');
  },
    get scanned() {
    return translate('assetDetail.findings.escaneada');
  },
    get skipped() {
    return translate('assetDetail.findings.no_escaneada');
  },
    get failed() {
    return translate('assetDetail.findings.escaneo_fallido');
  },
  };

/** «openssl, libssl3 +2» para la fila del CVE. */
export function packagesLabel(group: VulnerabilityGroup, shown = 2): string {
  const names = [...new Set(group.packages.map((p) => p.packageName))];
  const rest = names.length - shown;
  return names.slice(0, shown).join(', ') + (rest > 0 ? ` +${rest}` : '');
}

/**
 * Vulnerabilidades de un asset (las de su imagen si es un contenedor), una fila por CVE con los
 * paquetes afectados dentro, y con el filtro por defecto.
 */
@Component({
  selector: 'app-asset-findings',
  imports: [TranslocoPipe, 
    DatePipe,
    DecimalPipe,
    FormsModule,
    RouterLink,
    ButtonModule,
    CheckboxModule,
    MessageModule,
    SelectModule,
    TableModule,
    TagModule,
    TooltipModule,
    PriorityReasons,
    PriorityScore,
  ],
  template: `
    @if (image(); as img) {
      <p class="scan" data-scan>
        <i class="bi bi-layers" aria-hidden="true"></i>
        {{ 'assetDetail.findings.imagen' | transloco }} <code>{{ img.repoTags[0] ?? img.imageId.slice(0, 19) }}</code
        >:
        <p-tag
          [value]="scanLabels[img.scanStatus]"
          [severity]="img.scanStatus === 'scanned' ? 'success' : 'warn'"
        />
        @if (img.scannedAt) {
          <span class="muted">{{ 'assetDetail.findings.el' | transloco: { scannedAt: (img.scannedAt | date: 'short') } }}</span>
        }
        @if (img.trivyVersion) {
          <span class="muted">· Trivy {{ img.trivyVersion }}</span>
        }
        @if (img.scanReason) {
          <span class="muted">· {{ img.scanReason }}</span>
        }
      </p>
    }

    @if (scanDisabled()) {
      <p class="scan muted" data-scan-disabled>
        <i class="bi bi-slash-circle" aria-hidden="true"></i>
        {{ 'assetDetail.findings.escaneo_desactivado_por_la' | transloco }}
      </p>
    }
    @if (sbom(); as sb) {
      <p class="scan" data-sbom>
        <i class="bi bi-box-seam" aria-hidden="true"></i>
        {{ 'assetDetail.findings.sbom_paquetes' | transloco: { packageCount: sb.packageCount } }}
        @if (sb.os) {
          <span class="muted">· {{ sb.os.family }} {{ sb.os.name }}</span>
        }
        @if (sb.evaluatedAt) {
          <span class="muted">{{ 'assetDetail.findings.evaluado_el' | transloco: { evaluatedAt: (sb.evaluatedAt | date: 'short') } }}</span>
        }
        @if (sb.dbUpdatedAt) {
          <span class="muted"
            >{{ 'assetDetail.findings.bd_de_trivy_del' | transloco: { dbUpdatedAt: (sb.dbUpdatedAt | date: 'shortDate') } }}</span
          >
        }
        @if (sb.evaluationError) {
          <span class="muted"
            >{{ 'assetDetail.findings.ultima_re_evaluacion_fallida' | transloco: { evaluationError: sb.evaluationError } }}</span
          >
        }
      </p>
    } @else if (loaded() && !image()) {
      <p class="scan muted" data-sbom>
        <i class="bi bi-box-seam" aria-hidden="true"></i>
        {{ 'assetDetail.findings.sin_sbom_todavia_se' | transloco }}
      </p>
    }

    <p class="summary muted" data-total>
      {{ 'assetDetail.findings.una_fila_por_cve' | transloco: { total: total(), vulnerabilidades: (total() === 1 ? ('assetDetail.findings.vulnerabilidad_2' | transloco) : ('assetDetail.findings.vulnerabilidades' | transloco)), con_este_filtro: (filtered() ? ('assetDetail.findings.con_este_filtro' | transloco) : ('assetDetail.findings.en_total' | transloco)) } }}
      @if (hiddenCounts().length) {
        <span data-hidden>
          {{ 'assetDetail.findings.fuera_de_esta_vista' | transloco }}
          @for (h of hiddenCounts(); track h.reason; let last = $last) {
            <a
              href=""
              (click)="$event.preventDefault(); setNoise(true)"
              [attr.data-hidden-reason]="h.reason"
              >{{ formatCount(h.count) }} {{ hiddenLabels[h.reason] }}</a
            >{{ last ? '' : ' · ' }}
          }
          {{ 'assetDetail.findings.hallazgos' | transloco }}
        </span>
      }
    </p>

    <div class="filters">
      <span class="field">
        <label for="findingStatus">{{ 'assetDetail.findings.estado' | transloco }}</label>
        <p-select
          inputId="findingStatus"
          [options]="statusOptions"
          optionLabel="label"
          optionValue="value"
          [ngModel]="filter().status"
          (ngModelChange)="update({ status: $event })"
        />
      </span>
      <span class="field">
        <label for="minPriority">{{ 'assetDetail.findings.prioridad_minima' | transloco }}</label>
        <p-select
          inputId="minPriority"
          [options]="priorityOptions"
          optionLabel="label"
          optionValue="value"
          [ngModel]="filter().minPriority"
          (ngModelChange)="update({ minPriority: $event })"
          data-filter="prio"
        />
      </span>
      <span class="field">
        <label for="minSeverity">{{ 'assetDetail.findings.severidad_minima' | transloco }}</label>
        <p-select
          inputId="minSeverity"
          [options]="severityOptions"
          optionLabel="label"
          optionValue="value"
          [ngModel]="filter().minSeverity"
          (ngModelChange)="update({ minSeverity: $event })"
        />
      </span>
      <span class="check">
        <p-checkbox
          inputId="fixable"
          [binary]="true"
          [ngModel]="filter().fixable"
          (ngModelChange)="update({ fixable: $event })"
        />
        <label for="fixable">{{ 'assetDetail.findings.solo_con_parche' | transloco }}</label>
      </span>
      <span class="check">
        <p-checkbox
          inputId="assetNoise"
          [binary]="true"
          [ngModel]="withNoise()"
          (ngModelChange)="setNoise($event)"
          data-filter="noise"
        />
        <label
          for="assetNoise"
          [pTooltip]="'assetDetail.findings.kernels_instalados_que_no' | transloco"
          >{{ 'assetDetail.findings.incluir_lo_oculto' | transloco }}</label
        >
      </span>
      @if (filtered()) {
        <p-button
          [label]="'assetDetail.findings.ver_todas' | transloco"
          icon="bi bi-funnel"
          severity="secondary"
          [text]="true"
          (onClick)="setFilter(showAll(filter()), true)"
          data-action="show-all"
        />
      } @else {
        <p-button
          [label]="'assetDetail.findings.solo_lo_accionable' | transloco"
          icon="bi bi-funnel-fill"
          severity="secondary"
          [text]="true"
          (onClick)="setFilter(defaults, false)"
          data-action="defaults"
        />
      }
    </div>

    <p-table
      [value]="items()"
      [lazy]="true"
      [paginator]="true"
      [rows]="pageSize"
      [first]="first()"
      [totalRecords]="total()"
      [loading]="loading()"
      dataKey="vulnerabilityId"
      [expandedRowKeys]="expanded()"
      size="small"
      (onLazyLoad)="onLazyLoad($event)"
      (onRowExpand)="toggle($event.data.vulnerabilityId, true)"
      (onRowCollapse)="toggle($event.data.vulnerabilityId, false)"
    >
      <ng-template #header>
        <tr>
          <th style="width: 3rem"><span class="sr-only">{{ 'assetDetail.findings.paquetes' | transloco }}</span></th>
          <th style="width: 7.5rem">{{ 'assetDetail.findings.prioridad' | transloco }}</th>
          <th>{{ 'assetDetail.findings.vulnerabilidad' | transloco }}</th>
          <th style="width: 7rem">{{ 'assetDetail.findings.severidad' | transloco }}</th>
          <th>{{ 'assetDetail.findings.paquetes_afectados' | transloco }}</th>
          <th style="width: 8rem">{{ 'assetDetail.findings.parche' | transloco }}</th>
        </tr>
      </ng-template>
      <ng-template #body let-g let-expandedRow="expanded">
        <tr [attr.data-vulnerability]="g.vulnerabilityId" [class.noise]="!!g.noiseReason">
          <td>
            <p-button
              [pRowToggler]="g"
              [text]="true"
              [rounded]="true"
              severity="secondary"
              size="small"
              [icon]="expandedRow ? 'bi bi-chevron-down' : 'bi bi-chevron-right'"
              [ariaLabel]="(expandedRow ? ('assetDetail.findings.ocultar' | transloco) : ('assetDetail.findings.ver' | transloco)) + ('assetDetail.findings.los_paquetes_de' | transloco) + g.vulnerabilityId"
            />
          </td>
          <td><app-priority-score [priority]="g.priority" /></td>
          <td>
            <a [routerLink]="['/vulnerabilities', g.vulnerabilityId]" [state]="origin()">{{
              g.vulnerabilityId
            }}</a>
            @if (g.kev) {
              <p-tag value="KEV" severity="danger" icon="bi bi-fire" styleClass="kev" />
            }
            @if (g.title) {
              <div class="muted small">{{ g.title }}</div>
            }
            <app-priority-reasons [reasons]="g.priority?.reasons" />
          </td>
          <td>
            <p-tag [value]="g.severity" [severity]="severityTag[g.severity]" />
          </td>
          <td>
            <code>{{ packagesLabel(g) }}</code>
            <span class="muted small" data-package-count>
              · {{ g.packages.length }} {{ g.packages.length === 1 ? ('assetDetail.findings.paquete_2' | transloco) : ('assetDetail.findings.paquetes_2' | transloco) }}</span
            >
          </td>
          <td>
            @if (g.fixable) {
              <p-tag [value]="'assetDetail.findings.disponible' | transloco" severity="success" icon="bi bi-check2" />
            } @else {
              <span class="muted">{{ 'assetDetail.findings.sin_parche' | transloco }}</span>
            }
          </td>
        </tr>
      </ng-template>
      <ng-template #expandedrow let-g>
        <tr class="packages-row">
          <td></td>
          <td colspan="5">
            <table class="packages" [attr.data-packages]="g.vulnerabilityId">
              <thead>
                <tr>
                  <th>{{ 'assetDetail.findings.paquete' | transloco }}</th>
                  <th>{{ 'assetDetail.findings.instalada' | transloco }}</th>
                  <th>{{ 'assetDetail.findings.corregida_en' | transloco }}</th>
                  <th>{{ 'assetDetail.findings.estado' | transloco }}</th>
                  <th>{{ 'assetDetail.findings.prioridad' | transloco }}</th>
                </tr>
              </thead>
              <tbody>
                @for (p of g.packages; track p.findingId) {
                  <tr>
                    <td>
                      <code>{{ p.packageName }}</code>
                      @if (p.pkgPath) {
                        <div class="muted small">{{ p.pkgPath }}</div>
                      }
                    </td>
                    <td><code>{{ p.installedVersion }}</code></td>
                    <td>
                      @if (p.fixedVersion) {
                        <code>{{ p.fixedVersion }}</code>
                      } @else {
                        <span class="muted">{{ 'assetDetail.findings.sin_parche_2' | transloco }}</span>
                      }
                    </td>
                    <td>
                      @if (p.status === 'accepted' && p.acceptance) {
                        <span class="accepted" [pTooltip]="acceptanceTooltip(p.acceptance)" tabindex="0" data-accepted>
                          <i class="bi bi-shield-check" aria-hidden="true"></i> {{ statusLabels[p.status] }}
                        </span>
                      } @else {
                        {{ statusLabels[p.status] }}
                      }
                    </td>
                    <td>
                      {{ p.priority ?? '—' }}
                      @if (p.noiseReason) {
                        <span class="muted small">· {{ hiddenLabels[p.noiseReason] }}</span>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </td>
        </tr>
      </ng-template>
      <ng-template #emptymessage>
        <tr>
          <td colspan="6" class="muted">
            @if (filtered()) {
              {{ 'assetDetail.findings.nada_que_corregir_con' | transloco }}
              <a
                href=""
                (click)="$event.preventDefault(); setFilter(showAll(filter()), true)"
                >{{ 'assetDetail.findings.ver_todas' | transloco }}</a
              >
            } @else {
              {{ 'assetDetail.findings.sin_vulnerabilidades' | transloco }}
            }
          </td>
        </tr>
      </ng-template>
    </p-table>
    @if (error(); as message) {
      <p-message severity="error" icon="bi bi-exclamation-triangle">{{
        message
      }}</p-message>
    }
  `,
  styles: `
    .scan {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 1rem;
      align-items: flex-end;
      margin-bottom: 0.75rem;
    }
    .field {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }
    .check {
      display: inline-flex;
      gap: 0.5rem;
      align-items: center;
      padding-bottom: 0.5rem;
    }
    .muted {
      color: var(--p-text-muted-color);
    }
    .small {
      font-size: 0.8rem;
    }
    tr.noise > td {
      opacity: 0.7;
    }
    :host ::ng-deep .kev {
      margin-left: 0.4rem;
      font-size: 0.7rem;
    }
    a {
      color: var(--p-primary-color);
      text-decoration: none;
    }
    .summary {
      margin: 0 0 0.75rem;
    }
    .packages {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
      th,
      td {
        text-align: left;
        padding: 0.3rem 0.5rem;
        border-bottom: 1px solid var(--p-content-border-color);
      }
      th {
        font-weight: 600;
        color: var(--p-text-muted-color);
      }
    }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip: rect(0 0 0 0);
    }
  `,
})
export class AssetFindings {
  /** Como `toLocaleString` del idioma activo (sin agrupar 4 cifras en español). */
  protected formatCount(n: number): string {
    return n.toLocaleString(activeLocale());
  }

  private readonly api = inject(FindingsApi);
  private readonly datePipe = new DatePipe(inject(LOCALE_ID));

  protected acceptanceTooltip(a: FindingAcceptance): string {
    return acceptanceText(a, this.datePipe);
  }

  readonly assetId = input.required<string>();
  /** Escaneo desactivado por su política (§10): se avisa y sus findings no cuentan fuera. */
  readonly scanDisabled = input(false);
  /** Nombre del asset, para el «← volver» de la ficha del CVE. */
  readonly assetName = input<string>();
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);

  /** Estado de la navegación al CVE: volver a esta ficha (con la pestaña, que va en la URL). */
  protected origin(): { from: VulnerabilityOrigin } | undefined {
    const label = this.assetName();
    return label ? { from: { url: this.router.url, label } } : undefined;
  }

  protected readonly pageSize = FINDINGS_PAGE;
  protected readonly defaults = DEFAULT_FINDINGS_FILTER;
  protected readonly showAll = showAll;
  protected readonly severityTag: Readonly<Record<string, TagSeverity>> =
    SEVERITY_TAG;
  protected readonly statusLabels: Readonly<Record<string, string>> =
    STATUS_LABELS;
  protected readonly scanLabels: Readonly<Record<string, string>> =
    SCAN_STATUS_LABELS;
  protected readonly statusOptions = [
    { label: translate('assetDetail.findings.todos'), value: null },
    ...FINDING_STATUSES.map((s) => ({ label: STATUS_LABELS[s], value: s })),
  ];
  protected readonly hiddenLabels: Readonly<Record<string, string>> =
    HIDDEN_REASON_LABELS;
  protected readonly priorityOptions = PRIORITY_OPTIONS;
  protected readonly severityOptions = [
    { label: translate('assetDetail.findings.todas'), value: null },
    ...[...SEVERITIES]
      .reverse()
      .map((s) => ({ label: translate('assetDetail.findings.o_mas_2', { s }), value: s })),
  ];

  /**
   * Filtro de la pestaña, en la URL de la ficha (`?status=&min=&fixable=`, como la lista): al volver
   * de la ficha de un CVE se ve lo mismo que antes.
   */
  protected readonly filter = signal<FindingsFilter>(
    filterFromParams(this.route.snapshot.queryParams),
  );
  /**
   * `?noise=1`: también el ruido (kernel no en uso, sin corrección prevista). Por defecto fuera,
   * como en la vista principal: dnf guarda varios kernels y los antiguos llevan cientos de CVE ya
   * corregidos en el que corre.
   */
  protected readonly withNoise = signal(
    this.route.snapshot.queryParams['noise'] === '1',
  );
  protected readonly filtered = computed(
    () => isFiltered(this.filter()) || !this.withNoise(),
  );
  /** Findings fuera por ruido, por motivo (solo los que hay). */
  protected readonly hidden = signal<Partial<Record<NoiseReason, number>> | null>(
    null,
  );
  protected readonly hiddenCounts = computed(() => {
    const hidden = this.hidden() ?? {};
    return NOISE_REASONS.filter((r) => (hidden[r] ?? 0) > 0).map((reason) => ({
      reason,
      count: hidden[reason]!,
    }));
  });
  protected readonly items = signal<VulnerabilityGroup[]>([]);
  protected readonly expanded = signal<Record<string, boolean>>({});
  protected readonly packagesLabel = packagesLabel;
  protected readonly total = signal(0);
  protected readonly first = signal(0);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly image = signal<ContainerImageSummary | null>(null);
  protected readonly sbom = signal<SbomSummary | null>(null);
  /** Ya llegó la primera página (para no avisar de «sin SBOM» mientras carga). */
  protected readonly loaded = signal(false);
  private request = 0;

  update(change: Partial<FindingsFilter>): void {
    this.setFilter({ ...this.filter(), ...change });
  }

  /** Con o sin el ruido (y, si se indica, también cambia eso). */
  setFilter(filter: FindingsFilter, noise?: boolean): void {
    this.filter.set(filter);
    if (noise !== undefined) this.withNoise.set(noise);
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: {
        ...paramsFromFilter(filter),
        noise: this.withNoise() ? '1' : null,
      },
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
    this.load(0);
  }

  setNoise(on: boolean): void {
    this.setFilter(this.filter(), on);
  }

  onLazyLoad(event: TableLazyLoadEvent): void {
    this.load(event.first ?? 0);
  }

  toggle(id: string, open: boolean): void {
    this.expanded.update((e) => ({ ...e, [id]: open }));
  }

  private load(offset: number): void {
    const id = ++this.request;
    this.first.set(offset);
    this.loading.set(true);
    this.error.set(null);
    this.api
      .assetVulnerabilities(
        this.assetId(),
        {
          ...toQuery(this.filter(), { offset, limit: FINDINGS_PAGE }),
          includeNoise: this.withNoise(),
        },
      )
      .subscribe({
        next: (page) => {
          if (id !== this.request) return;
          this.items.set(page.items);
          this.expanded.set({});
          this.total.set(page.total);
          this.hidden.set(page.hidden ?? null);
          this.image.set(page.image);
          this.sbom.set(page.sbom);
          this.loaded.set(true);
          this.loading.set(false);
        },
        error: () => {
          if (id !== this.request) return;
          this.loading.set(false);
          this.error.set(translate('assetDetail.findings.no_se_pudieron_cargar'));
        },
      });
  }
}

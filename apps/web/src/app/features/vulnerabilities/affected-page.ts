import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import {
  SEVERITIES,
  type AffectedSearchItem,
  type AffectedSearchResult,
  type AffectedState,
  type CveWatchFeedStatus,
  type CveWatchSettings,
  type EarlyWarning,
  type EarlyWarningState,
  type Severity,
} from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { CheckboxModule } from '@openng/optimus-ui/checkbox';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TagModule } from '@openng/optimus-ui/tag';
import { ToggleSwitchModule } from '@openng/optimus-ui/toggleswitch';
import { firstValueFrom } from 'rxjs';
import { AffectedApi } from '../../core/api/affected-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';
import { ASSET_TYPE_LABELS, SEVERITY_TAG } from '../../shared/labels';

const STATE_LABELS: Record<AffectedState, string> = {
  get affected() {
    return translate('vulnerabilities.affectedPage.posiblemente_afectado');
  },
  get not_affected() {
    return translate('vulnerabilities.affectedPage.fuera_del_rango');
  },
  get unknown() {
    return translate('vulnerabilities.affectedPage.no_se_sabe_comparar');
  },
  get installed() {
    return translate('vulnerabilities.affectedPage.instalado');
  },
};

const STATE_TAG: Record<AffectedState, 'danger' | 'success' | 'secondary' | 'info'> = {
  affected: 'danger',
  not_affected: 'success',
  unknown: 'secondary',
  installed: 'info',
};

const KERNEL_LABELS: Record<string, string> = {
  get running() {
    return translate('vulnerabilities.affectedPage.kernel_en_uso');
  },
  get other() {
    return translate('vulnerabilities.affectedPage.otro_kernel_instalado');
  },
  get aux() {
    return translate('vulnerabilities.affectedPage.del_kernel_no_lo');
  },
  get guest() {
    return translate('vulnerabilities.affectedPage.usa_el_kernel_del');
  },
};

const WARNING_STATE_LABELS: Record<EarlyWarningState, string> = {
  get open() {
    return translate('vulnerabilities.affectedPage.sin_confirmar');
  },
  get confirmed() {
    return translate('vulnerabilities.affectedPage.confirmado_por_trivy');
  },
  get dismissed() {
    return translate('vulnerabilities.affectedPage.descartado');
  },
  get expired() {
    return translate('vulnerabilities.affectedPage.caducado');
  },
};

/**
 * «¿Estoy afectado?» y avisos tempranos (issue #5, DESIGN §9): cuando sale un CVE grave, qué
 * assets lo tienen según sus SBOMs guardados, sin esperar a la BD de Trivy. Lo que se ve aquí es
 * posible, no confirmado: lo confirma un escaneo o la re-evaluación con Trivy.
 */
@Component({
  selector: 'app-affected-page',
  imports: [TranslocoPipe, 
    DatePipe,
    FormsModule,
    RouterLink,
    ButtonModule,
    CardModule,
    CheckboxModule,
    InputTextModule,
    MessageModule,
    SelectModule,
    TagModule,
    ToggleSwitchModule,
  ],
  template: `
    <header class="page-head">
      <div>
        <h1><i class="bi bi-binoculars" aria-hidden="true"></i> {{ 'vulnerabilities.affectedPage.estoy_afectado' | transloco }}</h1>
        <p>
          {{ 'vulnerabilities.affectedPage.para_un_cve_recien' | transloco }}
          <strong>{{ 'vulnerabilities.affectedPage.posible' | transloco }}</strong> {{ 'vulnerabilities.affectedPage.hasta_que_un_escaneo' | transloco }}
        </p>
      </div>
      <a routerLink="/vulnerabilities" class="back"><i class="bi bi-arrow-left" aria-hidden="true"></i> {{ 'vulnerabilities.affectedPage.vulnerabilidades' | transloco }}</a>
    </header>

    <p-card styleClass="card" data-section="early-warnings">
      <ng-template #title>
        <i class="bi bi-bell" aria-hidden="true"></i> {{ 'vulnerabilities.affectedPage.avisos_tempranos' | transloco }}
        <small class="muted">{{ 'vulnerabilities.affectedPage.de_los_avisos_de' | transloco }}</small>
      </ng-template>
      <div class="toolbar">
        <p-select
          [options]="warningStates"
          optionLabel="label"
          optionValue="value"
          [ngModel]="warningState()"
          (ngModelChange)="warningState.set($event); loadWarnings()"
          [ariaLabel]="'vulnerabilities.affectedPage.estado_de_los_avisos' | transloco"
          size="small"
        />
        @if (canOperate()) {
          <p-button [label]="'vulnerabilities.affectedPage.comprobar_ahora' | transloco" icon="bi bi-arrow-repeat" size="small" severity="secondary"
            [outlined]="true" [loading]="checking()" (onClick)="check()" data-action="check-feeds" />
        }
        @for (f of feeds(); track f.ecosystem) {
          <small class="muted" [class.warn]="!!f.lastError">
            {{ f.ecosystem }}: {{ f.lastError ? 'error: ' + f.lastError : (f.checkedAt | date: 'short') }}
          </small>
        }
      </div>
      @if (warnings().length) {
        <table class="data-table" data-early-warnings>
          <thead>
            <tr><th>CVE</th><th>{{ 'vulnerabilities.affectedPage.asset' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.paquete' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.se_corrige_en' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.estado' | transloco }}</th><th></th></tr>
          </thead>
          <tbody>
            @for (w of warnings(); track w.id) {
              <tr>
                <td>
                  <a [routerLink]="['/vulnerabilities', w.vulnerabilityId]"><code>{{ w.vulnerabilityId }}</code></a>
                  @if (w.severity; as s) {
                    <p-tag [value]="s" [severity]="severityTag(s)" />
                  }
                  <small class="muted d-block">{{ w.advisoryId }} · {{ w.detectedAt | date: 'short' }}</small>
                </td>
                <td><a [routerLink]="['/assets', w.assetId]">{{ w.assetName }}</a></td>
                <td><code>{{ w.packageName }}</code> <small class="muted">{{ w.installedVersion }}</small></td>
                <td>{{ w.fixedVersion ?? ('vulnerabilities.affectedPage.sin_arreglo_aun' | transloco) }}</td>
                <td>
                  <p-tag [value]="warningLabel(w.state)" [severity]="w.state === 'open' ? 'warn' : 'secondary'" />
                  @if (w.resolution) {
                    <small class="muted d-block">{{ w.resolution }}</small>
                  }
                </td>
                <td>
                  @if (w.state === 'open' && canDismiss()) {
                    <p-button [label]="'vulnerabilities.affectedPage.descartar' | transloco" size="small" [text]="true" severity="secondary"
                      (onClick)="dismiss(w)" data-action="dismiss-warning" />
                  }
                </td>
              </tr>
            }
          </tbody>
        </table>
      } @else {
        <span class="muted">{{ (warningState() === 'open' ? 'vulnerabilities.affectedPage.ningun_aviso_abierto' : 'vulnerabilities.affectedPage.ningun_aviso') | transloco }}</span>
      }
    </p-card>

    <p-card styleClass="card" data-section="affected-search">
      <ng-template #title><i class="bi bi-search" aria-hidden="true"></i> {{ 'vulnerabilities.affectedPage.buscar_un_paquete' | transloco }}</ng-template>
      <form class="search" (ngSubmit)="search()">
        <div class="field">
          <label for="pkg">{{ 'vulnerabilities.affectedPage.paquete_o_paquete_de' | transloco }}</label>
          <input pInputText id="pkg" name="pkg" [placeholder]="'vulnerabilities.affectedPage.linux_openssl' | transloco" [(ngModel)]="pkg" required />
        </div>
        <div class="field">
          <label for="family">{{ 'vulnerabilities.affectedPage.distro' | transloco }}</label>
          <input pInputText id="family" name="family" [placeholder]="'vulnerabilities.affectedPage.ubuntu' | transloco" [(ngModel)]="osFamily" />
        </div>
        <div class="field">
          <label for="osver">{{ 'vulnerabilities.affectedPage.version' | transloco }}</label>
          <input pInputText id="osver" name="osver" placeholder="24.04" [(ngModel)]="osVersion" />
        </div>
        <div class="field">
          <label for="introduced">{{ 'vulnerabilities.affectedPage.afectada_desde' | transloco }}</label>
          <input pInputText id="introduced" name="introduced" [placeholder]="'vulnerabilities.affectedPage.siempre' | transloco" [(ngModel)]="introduced" />
        </div>
        <div class="field">
          <label for="fixed">{{ 'vulnerabilities.affectedPage.corregida_en' | transloco }}</label>
          <input pInputText id="fixed" name="fixed" placeholder="6.8.0-50.50" [(ngModel)]="fixed" />
        </div>
        <p-button type="submit" [label]="'vulnerabilities.affectedPage.buscar' | transloco" icon="bi bi-search" [loading]="searching()" [disabled]="!pkg.trim()"
          data-action="affected-search" />
      </form>
      <small class="muted">
        {{ 'vulnerabilities.affectedPage.sin_versiones_dice_quien' | transloco }}
      </small>
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
      }
      @if (result(); as r) {
        <p class="summary" data-affected-summary>
          {{ 'vulnerabilities.affectedPage.asset_s_con_el' | transloco: { assets: r.assets } }}
          @if (ranged()) {
            · <strong>{{ 'vulnerabilities.affectedPage.posiblemente_afectado_s' | transloco: { affectedAssets: r.affectedAssets } }}</strong>
          }
          @if (r.truncated) {
            · <span class="warn">{{ 'vulnerabilities.affectedPage.lista_cortada' | transloco }}</span>
          }
        </p>
        @if (r.items.length) {
          <table class="data-table" data-affected-results>
            <thead>
              <tr><th><span class="sr-only">{{ 'vulnerabilities.affectedPage.seleccionar' | transloco }}</span></th><th>{{ 'vulnerabilities.affectedPage.asset' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.paquete' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.version' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.distro' | transloco }}</th><th>{{ 'vulnerabilities.affectedPage.estado' | transloco }}</th></tr>
            </thead>
            <tbody>
              @for (i of r.items; track i.assetId + i.packageName) {
                <tr>
                  <td>
                    <p-checkbox [binary]="true" [ngModel]="selected().has(i.assetId)"
                      (ngModelChange)="toggle(i.assetId, $event)" [ariaLabel]="('vulnerabilities.affectedPage.seleccionar_2' | transloco) + i.assetName" />
                  </td>
                  <td>
                    <a [routerLink]="['/assets', i.assetId]">{{ i.assetName }}</a>
                    <small class="muted d-block">{{ typeLabel(i) }}</small>
                  </td>
                  <td>
                    <code>{{ i.packageName }}</code>
                    @if (i.srcName) {
                      <small class="muted d-block">{{ 'vulnerabilities.affectedPage.origen' | transloco: { srcName: i.srcName } }}</small>
                    }
                  </td>
                  <td><code>{{ i.version }}</code></td>
                  <td>{{ i.osFamily ?? '—' }} {{ i.osName ?? '' }}</td>
                  <td>
                    <p-tag [value]="stateLabel(i.state)" [severity]="stateTag(i.state)" />
                    @if (i.kernel) {
                      <small class="muted d-block">
                        {{ kernelLabel(i.kernel) }}
                        @if (i.runningKernel) {
                          {{ 'vulnerabilities.affectedPage.arrancado' | transloco: { runningKernel: i.runningKernel } }}
                        }
                      </small>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
          <div class="toolbar">
            <p-button [label]="'vulnerabilities.affectedPage.seleccionar_los_afectados' | transloco" size="small" [text]="true" (onClick)="selectAffected()" />
            @if (canOperate()) {
              <p-button [label]="'vulnerabilities.affectedPage.re_escanear_seleccionado_s' | transloco: { size: selected().size }" icon="bi bi-arrow-repeat"
                size="small" [disabled]="!selected().size" [loading]="rescanning()" (onClick)="rescan()"
                data-action="rescan-selected" />
            }
          </div>
        }
      }
    </p-card>

    @if (watch(); as w) {
      <p-card styleClass="card" data-section="cve-watch-settings">
        <ng-template #title><i class="bi bi-sliders" aria-hidden="true"></i> {{ 'vulnerabilities.affectedPage.vigilancia' | transloco }}</ng-template>
        <div class="settings">
          <div class="row">
            <p-toggleswitch inputId="watchEnabled" [ngModel]="w.enabled" (ngModelChange)="patch({ enabled: $event })" [disabled]="!canConfigure()" />
            <label for="watchEnabled">{{ 'vulnerabilities.affectedPage.vigilar_los_avisos_de' | transloco }}</label>
          </div>
          <div class="row">
            <label for="minSeverity">{{ 'vulnerabilities.affectedPage.severidad_minima' | transloco }}</label>
            <p-select inputId="minSeverity" [options]="severities" [ngModel]="w.minSeverity"
              (ngModelChange)="patch({ minSeverity: $event })" [disabled]="!canConfigure()" size="small" />
          </div>
          <div class="row">
            <p-checkbox inputId="watchUnrated" [binary]="true" [ngModel]="w.includeUnrated" (ngModelChange)="patch({ includeUnrated: $event })"
              [disabled]="!canConfigure()" />
            <label for="watchUnrated">{{ 'vulnerabilities.affectedPage.tambien_los_avisos_sin' | transloco }}</label>
          </div>
          <div class="row">
            <p-checkbox inputId="watchKev" [binary]="true" [ngModel]="w.kevOnly" (ngModelChange)="patch({ kevOnly: $event })"
              [disabled]="!canConfigure()" />
            <label for="watchKev">{{ 'vulnerabilities.affectedPage.solo_los_que_ya' | transloco }}</label>
          </div>
          <small class="muted">{{ 'vulnerabilities.affectedPage.los_que_estan_en' | transloco }}</small>
        </div>
      </p-card>
    }
  `,
  styles: `
    :host {
      display: grid;
      gap: 1rem;
    }
    .page-head {
      display: flex;
      justify-content: space-between;
      gap: 1rem;
      align-items: start;
    }
    .muted {
      color: var(--p-text-muted-color);
    }
    .warn {
      color: var(--p-orange-500);
    }
    .d-block {
      display: block;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      align-items: center;
      margin: 0.5rem 0;
    }
    .search {
      display: flex;
      flex-wrap: wrap;
      gap: 0.75rem;
      align-items: end;
      margin-bottom: 0.5rem;
    }
    .field {
      display: grid;
      gap: 0.25rem;
    }
    .data-table {
      width: 100%;
      border-collapse: collapse;
    }
    .data-table th,
    .data-table td {
      text-align: left;
      padding: 0.4rem 0.5rem;
      border-bottom: 1px solid var(--p-content-border-color);
      vertical-align: top;
    }
    .settings {
      display: grid;
      gap: 0.6rem;
    }
    .row {
      display: flex;
      gap: 0.5rem;
      align-items: center;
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
export class AffectedPage {
  private readonly api = inject(AffectedApi);
  private readonly messages = inject(MessageService);
  private readonly auth = inject(AuthService);

  protected readonly canOperate = computed(() => this.auth.can('assets.operate'));
  protected readonly canDismiss = computed(() => this.auth.can('findings.accept'));
  protected readonly canConfigure = computed(() => this.auth.can('policy.write'));

  protected readonly warningStates = [
    { label: translate('vulnerabilities.affectedPage.abiertos'), value: 'open' },
    { label: translate('vulnerabilities.affectedPage.confirmados'), value: 'confirmed' },
    { label: translate('vulnerabilities.affectedPage.descartados'), value: 'dismissed' },
    { label: translate('vulnerabilities.affectedPage.caducados'), value: 'expired' },
  ];
  protected readonly severities = SEVERITIES.filter((s) => s !== 'UNKNOWN');

  protected readonly warningState = signal<EarlyWarningState>('open');
  protected readonly warnings = signal<EarlyWarning[]>([]);
  protected readonly feeds = signal<CveWatchFeedStatus[]>([]);
  protected readonly watch = signal<CveWatchSettings | null>(null);
  protected readonly checking = signal(false);

  protected pkg = '';
  protected osFamily = '';
  protected osVersion = '';
  protected introduced = '';
  protected fixed = '';
  protected readonly searching = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly result = signal<AffectedSearchResult | null>(null);
  protected readonly ranged = signal(false);
  protected readonly selected = signal(new Set<string>());
  protected readonly rescanning = signal(false);

  constructor() {
    this.loadWarnings();
    this.api.feeds().subscribe({ next: (f) => this.feeds.set(f), error: () => undefined });
    this.api.settings().subscribe({ next: (s) => this.watch.set(s), error: () => undefined });
  }

  loadWarnings(): void {
    this.api.earlyWarnings({ state: this.warningState(), limit: 200 }).subscribe({
      next: (page) => this.warnings.set(page.items),
      error: () => this.warnings.set([]),
    });
  }

  protected async check(): Promise<void> {
    this.checking.set(true);
    try {
      await firstValueFrom(this.api.check());
      this.messages.add({
        severity: 'info',
        summary: translate('vulnerabilities.affectedPage.comprobacion_encolada'),
        detail: translate('vulnerabilities.affectedPage.los_avisos_nuevos_saldran'),
      });
    } catch (err) {
      this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vulnerabilities.affectedPage.no_se_pudo_encolar')) });
    } finally {
      this.checking.set(false);
    }
  }

  protected dismiss(w: EarlyWarning): void {
    this.api.dismiss(w.id).subscribe({
      next: () => this.loadWarnings(),
      error: (err: unknown) =>
        this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vulnerabilities.affectedPage.no_se_pudo_descartar')) }),
    });
  }

  protected async search(): Promise<void> {
    if (!this.pkg.trim()) return;
    this.searching.set(true);
    this.error.set(null);
    this.selected.set(new Set());
    const query = {
      package: this.pkg.trim(),
      osFamily: this.osFamily.trim() || undefined,
      osVersion: this.osVersion.trim() || undefined,
      introduced: this.introduced.trim() || undefined,
      fixed: this.fixed.trim() || undefined,
    };
    try {
      this.result.set(await firstValueFrom(this.api.search(query)));
      this.ranged.set(!!(query.introduced || query.fixed));
    } catch (err) {
      this.result.set(null);
      this.error.set(apiErrorMessage(err, translate('vulnerabilities.affectedPage.no_se_pudo_buscar')));
    } finally {
      this.searching.set(false);
    }
  }

  protected toggle(assetId: string, on: boolean): void {
    const next = new Set(this.selected());
    if (on) next.add(assetId);
    else next.delete(assetId);
    this.selected.set(next);
  }

  protected selectAffected(): void {
    const items = this.result()?.items ?? [];
    this.selected.set(new Set(items.filter((i) => i.state === 'affected').map((i) => i.assetId)));
  }

  protected async rescan(): Promise<void> {
    this.rescanning.set(true);
    try {
      const res = await firstValueFrom(this.api.rescan([...this.selected()]));
      const skipped = res.skipped.length ? translate('vulnerabilities.affectedPage.sin_poder_escanear', { skipped: res.skipped.length }) : '';
      this.messages.add({
        severity: res.jobs.length ? 'success' : 'warn',
        summary: translate('vulnerabilities.affectedPage.escaneo_s_encolado_s', { jobs: res.jobs.length, skipped }),
        detail: res.skipped.map((s) => `${s.name}: ${s.reason}`).join(' · ') || undefined,
      });
    } catch (err) {
      this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vulnerabilities.affectedPage.no_se_pudo_re')) });
    } finally {
      this.rescanning.set(false);
    }
  }

  protected async patch(change: Partial<CveWatchSettings>): Promise<void> {
    const current = this.watch();
    if (!current) return;
    try {
      this.watch.set(await firstValueFrom(this.api.saveSettings({ ...current, ...change })));
    } catch (err) {
      this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vulnerabilities.affectedPage.no_se_pudo_guardar')) });
    }
  }

  protected stateLabel(s: AffectedState): string {
    return STATE_LABELS[s];
  }
  protected stateTag(s: AffectedState) {
    return STATE_TAG[s];
  }
  protected kernelLabel(k: string): string {
    return KERNEL_LABELS[k] ?? k;
  }
  protected warningLabel(s: EarlyWarningState): string {
    return WARNING_STATE_LABELS[s];
  }
  protected severityTag(s: Severity) {
    return SEVERITY_TAG[s];
  }
  protected typeLabel(i: AffectedSearchItem): string {
    return ASSET_TYPE_LABELS[i.assetType];
  }
}

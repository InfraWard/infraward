import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import {
  Component,
  computed,
  inject,
  input,
  output,
  signal,
  type OnInit,
} from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  INVENTORY_POLICY_FIELDS,
  scanDisabledReason,
  type Asset,
  type AssetPolicy,
  type InventoryPolicyField,
  type InventoryPolicyFields,
} from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { MessageModule } from '@openng/optimus-ui/message';
import { TagModule } from '@openng/optimus-ui/tag';
import { MaintenanceApi } from '../../core/api/maintenance-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';
import {
  POLICY_FIELD_LABELS,
  policySourceLabel,
  policyValueLabel,
} from '../../shared/maintenance-labels';
import { PolicyForm } from '../../shared/policy-form';

/**
 * Bloque «Política de inventario» del resumen (DESIGN §10): valor efectivo de cada campo y de
 * dónde sale (propia, heredada, por etiqueta, global), la reconciliación de su nodo raíz y, para
 * admin, el diálogo para fijar o quitar la regla propia.
 */
@Component({
  selector: 'app-asset-policy',
  imports: [TranslocoPipe, 
    DatePipe,
    RouterLink,
    ButtonModule,
    CardModule,
    DialogModule,
    MessageModule,
    TagModule,
    PolicyForm,
  ],
  template: `
    <p-card styleClass="card" data-section="policy">
      <ng-template #title>
        <i class="bi bi-sliders" aria-hidden="true"></i> {{ 'assetDetail.policy.politica_de_inventario' | transloco }}
      </ng-template>
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
      } @else if (policy(); as p) {
        <dl>
          @for (row of rows(); track row.field) {
            <dt>{{ row.label }}</dt>
            <dd [attr.data-policy]="row.field">
              <strong>{{ row.value }}</strong>
              <span class="muted small" [class.own]="row.own"> · {{ row.source }}</span>
            </dd>
          }
          <dt>{{ 'assetDetail.policy.reconciliacion' | transloco }}</dt>
          <dd data-policy="root">
            @if (p.reconcileRoot; as root) {
              @if (root.id === asset().id) {
                @if (p.reconciledAt) {
                  {{ 'assetDetail.policy.ultima' | transloco: { reconciledAt: (p.reconciledAt | date: 'short') } }}
                } @else {
                  {{ 'assetDetail.policy.aun_no_se_ha' | transloco }}
                }
                @if (p.nextReconcileAt) {
                  <span class="muted small"> {{ 'assetDetail.policy.siguiente_hacia_las' | transloco: { nextReconcileAt: (p.nextReconcileAt | date: 'short') } }}</span>
                }
              } @else {
                {{ 'assetDetail.policy.con_su_nodo_raiz' | transloco }}
                <a [routerLink]="['/assets', root.id]">{{ root.name }}</a>
              }
            } @else {
              <span class="muted">{{ 'assetDetail.policy.no_se_reconcilia_sin' | transloco }}</span>
            }
          </dd>
        </dl>
        @if (!p.effective.values.scanEnabled) {
          <p class="muted small scan-off" data-scan-disabled>
            <i class="bi bi-slash-circle" aria-hidden="true"></i>
            {{ 'assetDetail.policy.no_se_generan_sbom' | transloco: { effective: scanReason(p.effective) } }}
          </p>
        }
        @if (auth.can('policy.write')) {
          <div class="actions">
            <p-button
              [label]="p.rule ? ('assetDetail.policy.cambiar_la_regla_propia' | transloco) : ('assetDetail.policy.fijar_una_regla_propia' | transloco)"
              icon="bi bi-pencil"
              size="small"
              severity="secondary"
              [outlined]="true"
              (onClick)="edit()"
              data-action="edit-policy"
            />
            @if (isRoot()) {
              <p-button
                [label]="'assetDetail.policy.reconciliar_ahora' | transloco"
                icon="bi bi-arrow-clockwise"
                size="small"
                severity="secondary"
                [text]="true"
                [loading]="busy()"
                (onClick)="reconcile()"
                data-action="reconcile"
              />
            }
          </div>
        }
      } @else {
        <p class="muted">{{ 'assetDetail.policy.cargando' | transloco }}</p>
      }
    </p-card>

    <p-dialog
      [header]="'assetDetail.policy.politica_de' | transloco: { name: asset().name }"
      [visible]="editing()"
      (visibleChange)="editing.set($event)"
      [modal]="true"
      [style]="{ width: 'min(34rem, 95vw)' }"
      data-dialog="policy"
    >
      <p class="muted small intro">
        {{ 'assetDetail.policy.una_regla_en_este' | transloco }}
      </p>
      <app-policy-form [(value)]="draft" id="asset-policy" />
      @if (saveError(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle" styleClass="mt">{{ message }}</p-message>
      }
      <ng-template #footer>
        @if (policy()?.rule) {
          <p-button
            [label]="'assetDetail.policy.quitar_la_regla_propia' | transloco"
            icon="bi bi-x-lg"
            severity="danger"
            [text]="true"
            [disabled]="busy()"
            (onClick)="removeRule()"
            data-action="remove-policy"
          />
        }
        <p-button [label]="'assetDetail.policy.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="editing.set(false)" />
        <p-button
          [label]="'assetDetail.policy.guardar' | transloco"
          icon="bi bi-check-lg"
          [loading]="busy()"
          (onClick)="save()"
          data-action="save-policy"
        />
      </ng-template>
    </p-dialog>
  `,
  styles: `
    dl {
      display: grid;
      grid-template-columns: max-content minmax(0, 1fr);
      gap: 0.35rem 1rem;
      margin: 0;
    }
    dt {
      color: var(--p-text-muted-color);
    }
    dd {
      margin: 0;
      overflow-wrap: anywhere;
    }
    .own {
      color: var(--p-primary-color);
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-top: 0.85rem;
    }
    .scan-off {
      margin: 0.75rem 0 0;
    }
    .intro {
      margin-top: 0;
    }
    :host ::ng-deep .mt {
      margin-top: 0.75rem;
    }
    @media (max-width: 599.98px) {
      dl {
        grid-template-columns: minmax(0, 1fr);
        gap: 0.1rem;
      }
      dt:not(:first-child) {
        margin-top: 0.4rem;
      }
    }
  `,
})
export class AssetPolicyBlock implements OnInit {
  private readonly api = inject(MaintenanceApi);
  private readonly messages = inject(MessageService);
  protected readonly auth = inject(AuthService);

  readonly asset = input.required<Asset>();
  /** La política cambió (la ficha recarga lo que depende de ella). */
  readonly changed = output<void>();

  protected readonly policy = signal<AssetPolicy | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly editing = signal(false);
  protected readonly busy = signal(false);
  protected readonly saveError = signal<string | null>(null);
  protected draft: InventoryPolicyFields = {};
  protected readonly scanReason = scanDisabledReason;

  protected readonly isRoot = computed(
    () => this.policy()?.reconcileRoot?.id === this.asset().id,
  );

  protected readonly rows = computed(() => {
    const p = this.policy();
    if (!p) return [];
    return INVENTORY_POLICY_FIELDS.filter(
      // El intervalo solo actúa en las raíces.
      (f) => f !== 'reconcileIntervalMinutes' || this.isRoot(),
    ).map((field: InventoryPolicyField) => ({
      field,
      label: POLICY_FIELD_LABELS[field],
      value: policyValueLabel(field, p.effective.values[field]),
      source: policySourceLabel(p.effective.sources[field]),
      own: p.effective.sources[field].kind === 'own',
    }));
  });

  ngOnInit(): void {
    this.load();
  }

  private load(): void {
    this.api.assetPolicy(this.asset().id).subscribe({
      next: (p) => {
        this.policy.set(p);
        this.error.set(null);
      },
      error: (err: unknown) =>
        this.error.set(apiErrorMessage(err, translate('assetDetail.policy.no_se_pudo_leer'))),
    });
  }

  protected edit(): void {
    const rule = this.policy()?.rule;
    this.draft = {
      reconcileIntervalMinutes: rule?.reconcileIntervalMinutes ?? null,
      scanEnabled: rule?.scanEnabled ?? null,
      scanPeriodic: rule?.scanPeriodic ?? null,
      authAlerts: rule?.authAlerts ?? null,
      scanExclusions: rule?.scanExclusions ?? null,
    };
    this.saveError.set(null);
    this.editing.set(true);
  }

  protected save(): void {
    this.apply(this.api.setAssetPolicy(this.asset().id, this.draft), translate('assetDetail.policy.politica_guardada'));
  }

  protected removeRule(): void {
    this.apply(this.api.removeAssetPolicy(this.asset().id), translate('assetDetail.policy.regla_propia_quitada'));
  }

  private apply(
    request: ReturnType<MaintenanceApi['setAssetPolicy']>,
    summary: string,
  ): void {
    this.busy.set(true);
    request.subscribe({
      next: (p) => {
        this.busy.set(false);
        this.policy.set(p);
        this.editing.set(false);
        this.messages.add({ severity: 'success', summary, life: 4000 });
        this.changed.emit();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.saveError.set(apiErrorMessage(err, translate('assetDetail.policy.no_se_pudo_guardar')));
      },
    });
  }

  protected reconcile(): void {
    this.busy.set(true);
    this.api.reconcile(this.asset().id).subscribe({
      next: () => {
        this.busy.set(false);
        this.messages.add({
          severity: 'info',
          summary: translate('assetDetail.policy.reconciliacion_encolada'),
          detail: translate('assetDetail.policy.reconcileQueued'),
          life: 5000,
        });
        this.changed.emit();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.messages.add({
          severity: 'error',
          summary: translate('assetDetail.policy.no_se_pudo_reconciliar'),
          detail: apiErrorMessage(err, translate('assetDetail.policy.error_al_encolar_la')),
          life: 6000,
        });
      },
    });
  }
}

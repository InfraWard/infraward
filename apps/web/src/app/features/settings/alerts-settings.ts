import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, inject, signal, type OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {
  ALERT_CHANNEL_NAME_MAX,
  ALERT_EMAIL_RECIPIENTS_MAX,
  ALERT_WEBHOOK_SECRET_MAX,
  ALERT_WEBHOOK_SECRET_MIN,
  ALERT_ASSET_IDS_MAX,
  ALERT_ASSET_QUERY_MAX,
  ALERT_WEBHOOK_URL_MAX,
  ASSET_TYPES,
  alertAssetQueryIssues,
  NOTIFICATION_KINDS,
  type AlertChannel,
  type AlertChannelType,
  type AlertsStatus,
  type AssetSummary,
  type NotificationKind,
} from '@infraward/shared-types';
import { ConfirmationService, MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { MultiSelectModule } from '@openng/optimus-ui/multiselect';
import { TagModule } from '@openng/optimus-ui/tag';
import { ToggleSwitchModule } from '@openng/optimus-ui/toggleswitch';
import type { Observable } from 'rxjs';
import { AlertsApi } from '../../core/api/alerts-api';
import { apiErrorMessage } from '../../shared/api-errors';
import { AssetPicker } from '../../shared/asset-picker';
import { ASSET_TYPE_ICONS, ASSET_TYPE_LABELS } from '../../shared/labels';
import { NOTIFICATION_KIND_LABELS } from '../../shared/maintenance-labels';
import { QueryInput, SEARCH_ISSUE_LABELS } from '../../shared/query-input';

interface Draft {
  type: AlertChannelType;
  name: string;
  url: string;
  recipients: string;
  secret: string;
  /** Al editar: quitar el secreto de firma. */
  clearSecret: boolean;
  kinds: NotificationKind[];
  includeAdminOnly: boolean;
  /** Assets elegidos (cada uno con lo que contiene). */
  assets: AssetSummary[];
  /** Elegidos que ya no existen: se mantienen al guardar salvo que se quiten a mano. */
  missingAssetIds: string[];
  /** Filtro con la sintaxis de búsqueda del inventario. */
  assetQuery: string;
  enabled: boolean;
}

const EMPTY: Draft = {
  type: 'webhook',
  name: '',
  url: '',
  recipients: '',
  secret: '',
  clearSecret: false,
  kinds: [],
  includeAdminOnly: false,
  assets: [],
  missingAssetIds: [],
  assetQuery: '',
  enabled: true,
};

/** Destinatarios escritos separados por comas, espacios o líneas. */
export function parseRecipients(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).map((r) => r.trim()).filter(Boolean))];
}

/**
 * Ajustes › Alertas (`alerts.manage`, DESIGN §10): canales que reciben lo mismo que la campana,
 * por webhook (POST JSON firmado con HMAC-SHA256) o por correo (el SMTP del worker). La URL del
 * webhook y su secreto de firma solo se escriben: van al gestor de secretos y no vuelven.
 */
@Component({
  selector: 'app-alerts-settings',
  imports: [TranslocoPipe, 
    DatePipe,
    FormsModule,
    AssetPicker,
    QueryInput,
    ButtonModule,
    CardModule,
    DialogModule,
    InputTextModule,
    MessageModule,
    MultiSelectModule,
    TagModule,
    ToggleSwitchModule,
  ],
  template: `
    <p-card styleClass="block" data-block="alerts">
      <ng-template #title>
        <div class="title">
          <span>{{ 'settings.alertsSettings.canales_de_alertas' | transloco }}</span>
          <p-button [label]="'settings.alertsSettings.nuevo_canal' | transloco" icon="bi bi-plus-lg" size="small" (onClick)="openCreate()"
            data-action="new-channel" />
        </div>
      </ng-template>
      <p class="text-muted intro">
        {{ 'settings.alertsSettings.envian_fuera_de_infraward' | transloco }} <code>X-InfraWard-Signature</code>
        {{ 'settings.alertsSettings.hmac_sha256_de' | transloco }} <code>&lt;X-InfraWard-Timestamp&gt;.&lt;{{ 'settings.alertsSettings.cuerpo' | transloco }}&gt;</code>{{ 'settings.alertsSettings.o_por_correo' | transloco }}
      </p>
      @if (status(); as s) {
        @if (s.smtpConfigured === false) {
          <p-message severity="info" icon="bi bi-envelope-slash" data-smtp-missing>
            {{ 'settings.alertsSettings.el_worker_no_tiene' | transloco }}<code>SMTP_HOST</code>{{ 'settings.alertsSettings.los_canales_de_correo' | transloco }}
          </p-message>
        } @else if (s.smtpConfigured === null) {
          <p-message severity="warn" icon="bi bi-question-circle" data-worker-unknown>
            {{ 'settings.alertsSettings.el_worker_aun_no' | transloco }}
          </p-message>
        }
      }
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
      } @else if (loading()) {
        <p class="text-muted">{{ 'settings.alertsSettings.cargando' | transloco }}</p>
      } @else {
        <ul class="channels">
          @for (c of channels(); track c.id) {
            <li [attr.data-channel]="c.name">
              <div class="head">
                <span class="name">
                  <i class="bi {{ c.type === 'webhook' ? 'bi-broadcast' : 'bi-envelope' }}" aria-hidden="true"></i>
                  {{ c.name }}
                </span>
                <p-tag [value]="c.type === 'webhook' ? ('settings.alertsSettings.webhook' | transloco) : ('settings.alertsSettings.correo' | transloco)" severity="secondary" />
                @if (!c.enabled) {
                  <p-tag [value]="'settings.alertsSettings.desactivado' | transloco" severity="secondary" icon="bi bi-pause-circle" data-disabled />
                } @else if (c.lastErrorAt && (!c.lastSuccessAt || c.lastErrorAt > c.lastSuccessAt)) {
                  <p-tag [value]="'settings.alertsSettings.falla' | transloco" severity="danger" icon="bi bi-x-circle" data-state="error" />
                } @else if (c.lastSuccessAt) {
                  <p-tag [value]="'settings.alertsSettings.envia' | transloco" severity="success" icon="bi bi-check-circle" data-state="ok" />
                } @else {
                  <p-tag [value]="'settings.alertsSettings.sin_envios' | transloco" severity="warn" icon="bi bi-hourglass-split" />
                }
                @if (c.assetScopeOrphaned) {
                  <p-tag [value]="'settings.alertsSettings.no_recibe_nada' | transloco" severity="danger" icon="bi bi-slash-circle" data-orphaned />
                }
              </div>
              <dl class="facts">
                <div><dt>{{ 'settings.alertsSettings.destino' | transloco }}</dt><dd>
                  @if (c.type === 'webhook') {
                    <code>{{ c.host }}</code>{{ c.hasSecret ? ('settings.alertsSettings.firmado' | transloco) : ('settings.alertsSettings.sin_firma' | transloco) }}
                  } @else {
                    {{ c.recipients?.join(', ') }}
                  }
                </dd></div>
                <div><dt>{{ 'settings.alertsSettings.recibe' | transloco }}</dt><dd>{{ kindsText(c) }}</dd></div>
                <div><dt>{{ 'settings.alertsSettings.de_que_assets' | transloco }}</dt><dd data-assets>
                  @if (!c.assetIds?.length && !c.assetQuery) {
                    {{ 'settings.alertsSettings.todos_los_assets' | transloco }}
                  } @else {
                    @for (a of c.assets; track a.id) {
                      <span class="asset"><i class="bi {{ typeIcons[a.type] }}" aria-hidden="true"></i> {{ a.name }}</span>{{ $last ? '' : ', ' }}
                    }
                    @if (missingAssets(c); as n) {
                      <span class="text-muted">{{ c.assets.length ? ' · ' : '' }}{{ (n === 1 ? 'settings.alertsSettings.uno_que_ya_no_existe' : 'settings.alertsSettings.n_que_ya_no_existen') | transloco: { n } }}</span>
                    }
                    @if (c.assetQuery) {
                      {{ c.assetIds?.length ? ('settings.alertsSettings.y_que_cumplan' | transloco) : '' }}<code data-asset-query>{{ c.assetQuery }}</code>
                    }
                  }
                </dd></div>
                <div><dt>{{ 'settings.alertsSettings.ultimo_envio' | transloco }}</dt><dd>{{ c.lastSuccessAt ? (c.lastSuccessAt | date: 'short') : ('settings.alertsSettings.nunca' | transloco) }}</dd></div>
              </dl>
              @if (c.assetScopeOrphaned) {
                <p-message severity="warn" icon="bi bi-exclamation-triangle" data-orphaned-warning>
                  {{ 'settings.alertsSettings.ya_no_existe_ninguno' | transloco }}
                </p-message>
              }
              @if (c.lastError && c.lastErrorAt && (!c.lastSuccessAt || c.lastErrorAt > c.lastSuccessAt)) {
                <p-message severity="error" icon="bi bi-exclamation-triangle" data-last-error>
                  {{ c.lastErrorAt | date: 'short' }}: {{ c.lastError }}
                </p-message>
              }
              <div class="actions">
                <p-button [label]="'settings.alertsSettings.enviar_prueba' | transloco" icon="bi bi-send" size="small" severity="secondary"
                  [loading]="busy() === c.id + ':test'" (onClick)="test(c)" data-action="test-channel" />
                <p-button [label]="'settings.alertsSettings.editar' | transloco" icon="bi bi-pencil" size="small" severity="secondary" [text]="true"
                  (onClick)="openEdit(c)" data-action="edit-channel" />
                <p-button [label]="'settings.alertsSettings.borrar' | transloco" icon="bi bi-trash" size="small" severity="danger" [text]="true"
                  (onClick)="remove(c)" data-action="delete-channel" />
              </div>
            </li>
          } @empty {
            <li class="text-muted empty">{{ 'settings.alertsSettings.aun_no_hay_canales' | transloco }}</li>
          }
        </ul>
      }
    </p-card>

    <p-dialog [header]="editing() ? ('settings.alertsSettings.editar_2' | transloco) + editing()!.name : ('settings.alertsSettings.nuevo_canal_de_alertas' | transloco)"
      [visible]="formOpen()" (visibleChange)="formOpen.set($event)" [modal]="true"
      [style]="{ width: 'min(36rem, 95vw)' }" data-dialog="alert-channel">
      <form class="form" (ngSubmit)="save()">
        @if (!editing()) {
          <span class="label" id="channel-type">{{ 'settings.alertsSettings.tipo' | transloco }}</span>
          <div class="types" role="radiogroup" aria-labelledby="channel-type">
            @for (t of types; track t.value) {
              <button type="button" class="type" role="radio" [attr.aria-checked]="draft.type === t.value"
                [class.selected]="draft.type === t.value" (click)="draft.type = t.value" [attr.data-type]="t.value">
                <i class="bi {{ t.icon }}" aria-hidden="true"></i>
                <span><strong>{{ t.label }}</strong><small>{{ t.help }}</small></span>
              </button>
            }
          </div>
        }
        <label for="channel-name">{{ 'settings.alertsSettings.nombre' | transloco }}</label>
        <input pInputText id="channel-name" name="name" autocomplete="off" [maxlength]="nameMax"
          [(ngModel)]="draft.name" [placeholder]="'settings.alertsSettings.n8n_de_casa_guardia' | transloco" data-field="name" />
        @if (draft.type === 'webhook') {
          <label for="channel-url">URL{{ editing() ? ('settings.alertsSettings.dejala_vacia_para_no' | transloco) : '' }}</label>
          <input pInputText id="channel-url" name="url" type="password" autocomplete="off" spellcheck="false"
            [maxlength]="urlMax" [(ngModel)]="draft.url" placeholder="https://…" data-field="url" />
          <small class="text-muted">
            {{ 'settings.alertsSettings.suele_llevar_un_token' | transloco }}
            <code>ALERTS_WEBHOOK_ALLOW_PRIVATE</code>{{ status()?.allowPrivate ? ('settings.alertsSettings.activado' | transloco) : '' }}.
          </small>
          <label for="channel-secret">{{ 'settings.alertsSettings.secreto_de_firma_opcional' | transloco }}</label>
          <input pInputText id="channel-secret" name="secret" type="password" autocomplete="new-password"
            spellcheck="false" [maxlength]="secretMax" [(ngModel)]="draft.secret" [disabled]="draft.clearSecret"
            [placeholder]="editing()?.hasSecret ? ('settings.alertsSettings.guardado_escribe_otro_para' | transloco) : ('settings.alertsSettings.al_menos' | transloco) + secretMin + ' caracteres'"
            data-field="secret" />
          @if (editing()?.hasSecret) {
            <span class="inline">
              <p-toggleswitch inputId="channel-clear-secret" name="clearSecret" [(ngModel)]="draft.clearSecret"
                data-field="clear-secret" />
              <label for="channel-clear-secret" class="plain">{{ 'settings.alertsSettings.quitar_la_firma' | transloco }}</label>
            </span>
          }
        } @else {
          <label for="channel-recipients">{{ 'settings.alertsSettings.destinatarios' | transloco }}</label>
          <input pInputText id="channel-recipients" name="recipients" autocomplete="off"
            [(ngModel)]="draft.recipients" [placeholder]="'settings.alertsSettings.guardia_example_com_ops' | transloco" data-field="recipients" />
        }
        <label for="channel-kinds">{{ 'settings.alertsSettings.que_recibe' | transloco }}</label>
        <p-multiselect inputId="channel-kinds" name="kinds" [options]="kindOptions" optionLabel="label"
          optionValue="value" [(ngModel)]="draft.kinds" [placeholder]="'settings.alertsSettings.todas' | transloco" display="chip" appendTo="body"
          [showToggleAll]="false" data-field="kinds" />
        <span class="label" id="channel-assets-label">{{ 'settings.alertsSettings.de_que_assets' | transloco }}</span>
        <small class="text-muted">
          {{ 'settings.alertsSettings.ayuda_assets' | transloco }}
        </small>
        <app-asset-picker #assetPicker inputId="channel-assets" [types]="assetTypes"
          [placeholder]="'settings.alertsSettings.anade_un_asset' | transloco"
          (picked)="addAsset($event); assetPicker.clear()" data-field="assets" />
        @if (draft.assets.length || draft.missingAssetIds.length) {
          <ul class="picked" aria-labelledby="channel-assets-label">
            @for (a of draft.assets; track a.id) {
              <li [attr.data-picked-asset]="a.name">
                <i class="bi {{ typeIcons[a.type] }}" aria-hidden="true"></i>
                <span>{{ a.name }}</span>
                <small class="text-muted">{{ typeLabels[a.type] }}</small>
                <button type="button" class="remove" [attr.aria-label]="'settings.alertsSettings.quitar_asset' | transloco: { name: a.name }"
                  (click)="removeAsset(a)" data-action="remove-asset">
                  <i class="bi bi-x" aria-hidden="true"></i>
                </button>
              </li>
            }
            @for (id of draft.missingAssetIds; track id) {
              <li class="missing" data-picked-missing>
                <i class="bi bi-question-circle" aria-hidden="true"></i>
                <span>{{ 'settings.alertsSettings.asset_borrado' | transloco }}</span>
                <button type="button" class="remove" [attr.aria-label]="'settings.alertsSettings.quitar_asset_borrado' | transloco"
                  (click)="removeMissing(id)" data-action="remove-missing-asset">
                  <i class="bi bi-x" aria-hidden="true"></i>
                </button>
              </li>
            }
          </ul>
        }
        @if (draft.missingAssetIds.length; as n) {
          <small class="text-muted" data-missing-assets>
            {{ (n === 1 ? 'settings.alertsSettings.uno_elegido_ya_no_existe' : 'settings.alertsSettings.n_elegidos_ya_no_existen') | transloco: { n } }}
            @if (!draft.assets.length) {
              {{ 'settings.alertsSettings.mientras_no_elijas' | transloco }}
            }
          </small>
        }
        <span class="label" id="channel-asset-query-label">{{ 'settings.alertsSettings.filtro_de_assets_opcional' | transloco }}</span>
        <!-- Solo con el diálogo abierto: pide los tags y proyectos para autocompletar. -->
        @if (formOpen()) {
          <app-query-input scope="inventory" [value]="draft.assetQuery" (valueChange)="draft.assetQuery = $event"
            [placeholder]="'settings.alertsSettings.filtro_placeholder' | transloco" [ariaLabel]="'settings.alertsSettings.filtro_de_assets_del_canal' | transloco"
            data-field="asset-query" />
        }
        <span class="inline">
          <p-toggleswitch inputId="channel-admin-only" name="includeAdminOnly" [(ngModel)]="draft.includeAdminOnly"
            data-field="admin-only" />
          <label for="channel-admin-only" class="plain">{{ 'settings.alertsSettings.tambien_las_que_solo' | transloco }}</label>
        </span>
        <span class="inline">
          <p-toggleswitch inputId="channel-enabled" name="enabled" [(ngModel)]="draft.enabled" data-field="enabled" />
          <label for="channel-enabled" class="plain">{{ 'settings.alertsSettings.activo' | transloco }}</label>
        </span>
        @if (formError(); as message) {
          <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
        }
        <button type="submit" hidden></button>
      </form>
      <ng-template #footer>
        <p-button [label]="'settings.alertsSettings.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="formOpen.set(false)" />
        <p-button [label]="editing() ? ('settings.alertsSettings.guardar' | transloco) : ('settings.alertsSettings.crear' | transloco)" icon="bi bi-check-lg" [loading]="busy() === 'form'"
          (onClick)="save()" data-action="save-channel" />
      </ng-template>
    </p-dialog>
  `,
  styles: `
    .title {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
      justify-content: space-between;
    }
    .intro {
      margin: 0 0 1rem;
    }
    .channels {
      list-style: none;
      margin: 1rem 0 0;
      padding: 0;
      display: grid;
      gap: 1rem;
    }
    .channels > li:not(.empty) {
      border: 1px solid var(--p-content-border-color);
      border-radius: 8px;
      padding: 0.75rem 1rem;
      display: grid;
      gap: 0.6rem;
    }
    .head {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }
    .name {
      font-weight: 600;
      margin-right: 0.25rem;
    }
    .facts {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem 1.5rem;
      margin: 0;
    }
    .facts dt {
      font-size: 0.8rem;
      color: var(--p-text-muted-color);
    }
    .facts dd {
      margin: 0;
    }
    .asset i {
      color: var(--p-text-muted-color);
    }
    .picked {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }
    .picked li {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      padding: 0.15rem 0.25rem 0.15rem 0.6rem;
      border: 1px solid var(--p-content-border-color);
      border-radius: 999px;
    }
    .picked li.missing {
      border-style: dashed;
      color: var(--p-text-muted-color);
    }
    .picked .remove {
      border: none;
      background: none;
      color: inherit;
      cursor: pointer;
      padding: 0 0.2rem;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 0.25rem 0.5rem;
    }
    .form {
      display: grid;
      gap: 0.4rem;
    }
    .form label:not(.plain), .form .label {
      font-weight: 600;
      margin-top: 0.5rem;
    }
    .form small {
      display: block;
      line-height: 1.45;
    }
    .inline {
      display: flex;
      gap: 0.5rem;
      align-items: center;
      margin-top: 0.5rem;
    }
    .types {
      display: grid;
      gap: 0.5rem;
    }
    .type {
      display: flex;
      gap: 0.75rem;
      align-items: flex-start;
      text-align: left;
      padding: 0.6rem 0.75rem;
      border: 1px solid var(--p-content-border-color);
      border-radius: 8px;
      background: none;
      color: inherit;
      cursor: pointer;
      font: inherit;
    }
    .type i {
      font-size: 1.25rem;
    }
    .type small {
      display: block;
      color: var(--p-text-muted-color);
    }
    .type.selected {
      border-color: var(--p-primary-color);
      box-shadow: inset 0 0 0 1px var(--p-primary-color);
    }
  `,
})
export class AlertsSettings implements OnInit {
  private readonly api = inject(AlertsApi);
  private readonly messages = inject(MessageService);
  private readonly confirm = inject(ConfirmationService);

  protected readonly nameMax = ALERT_CHANNEL_NAME_MAX;
  protected readonly urlMax = ALERT_WEBHOOK_URL_MAX;
  protected readonly secretMin = ALERT_WEBHOOK_SECRET_MIN;
  protected readonly secretMax = ALERT_WEBHOOK_SECRET_MAX;
  protected readonly types: { value: AlertChannelType; label: string; icon: string; help: string }[] = [
    {
      value: 'webhook',
      label: translate('settings.alertsSettings.webhook'),
      icon: 'bi-broadcast',
      help: translate('settings.alertsSettings.post_json_a_una'),
    },
    {
      value: 'email',
      label: translate('settings.alertsSettings.correo'),
      icon: 'bi-envelope',
      help: translate('settings.alertsSettings.con_el_servidor_smtp'),
    },
  ];
  protected readonly assetTypes = ASSET_TYPES;
  protected readonly typeIcons: Readonly<Record<string, string>> = ASSET_TYPE_ICONS;
  protected readonly typeLabels: Readonly<Record<string, string>> = ASSET_TYPE_LABELS;
  protected readonly kindOptions = NOTIFICATION_KINDS.map((value) => ({
    value,
    label: NOTIFICATION_KIND_LABELS[value],
  }));

  protected readonly channels = signal<AlertChannel[]>([]);
  protected readonly status = signal<AlertsStatus | null>(null);
  protected readonly loading = signal(true);
  protected readonly error = signal<string | null>(null);
  protected readonly busy = signal<string | null>(null);
  protected readonly formOpen = signal(false);
  protected readonly editing = signal<AlertChannel | null>(null);
  protected readonly formError = signal<string | null>(null);
  protected draft: Draft = { ...EMPTY };

  ngOnInit(): void {
    this.load();
    this.api.status().subscribe({ next: (s) => this.status.set(s), error: () => undefined });
  }

  protected kindsText(c: AlertChannel): string {
    const kinds = c.kinds?.map((k) => NOTIFICATION_KIND_LABELS[k]).join(', ') ?? translate<string>('settings.alertsSettings.todas');
    return c.includeAdminOnly ? translate('settings.alertsSettings.tambien_las_de_solo', { kinds }) : kinds;
  }

  /** Assets elegidos que ya no existen (purgados): no salen en `assets`. */
  protected missingAssets(c: AlertChannel): number {
    return c.missingAssetIds.length;
  }

  protected addAsset(asset: AssetSummary): void {
    if (this.draft.assets.some((a) => a.id === asset.id)) return;
    this.draft.assets = [...this.draft.assets, asset];
  }

  protected removeAsset(asset: AssetSummary): void {
    this.draft.assets = this.draft.assets.filter((a) => a.id !== asset.id);
  }

  protected removeMissing(id: string): void {
    this.draft.missingAssetIds = this.draft.missingAssetIds.filter((m) => m !== id);
  }

  private load(): void {
    this.api.channels().subscribe({
      next: (list) => {
        this.channels.set(list);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        this.error.set(apiErrorMessage(err, translate('settings.alertsSettings.no_se_pudieron_cargar')));
      },
    });
  }

  protected openCreate(): void {
    this.editing.set(null);
    this.draft = { ...EMPTY, kinds: [], assets: [], missingAssetIds: [] };
    this.formError.set(null);
    this.formOpen.set(true);
  }

  protected openEdit(c: AlertChannel): void {
    this.editing.set(c);
    this.draft = {
      ...EMPTY,
      type: c.type,
      name: c.name,
      recipients: c.recipients?.join(', ') ?? '',
      kinds: c.kinds ?? [],
      includeAdminOnly: c.includeAdminOnly,
      assets: [...c.assets],
      missingAssetIds: [...c.missingAssetIds],
      assetQuery: c.assetQuery ?? '',
      enabled: c.enabled,
    };
    this.formError.set(null);
    this.formOpen.set(true);
  }

  protected save(): void {
    if (this.busy() === 'form') return;
    const d = this.draft;
    const name = d.name.trim();
    const url = d.url.trim();
    const secret = d.secret.trim();
    const recipients = parseRecipients(d.recipients);
    const editing = this.editing();
    if (!name) return this.formError.set(translate('settings.alertsSettings.escribe_un_nombre'));
    if (d.type === 'webhook' && !editing && !url) return this.formError.set(translate('settings.alertsSettings.pega_la_url_del'));
    if (d.type === 'email' && !recipients.length) return this.formError.set(translate('settings.alertsSettings.escribe_al_menos_un'));
    if (recipients.length > ALERT_EMAIL_RECIPIENTS_MAX)
      return this.formError.set(translate('settings.alertsSettings.como_mucho_destinatarios', { ALERT_EMAIL_RECIPIENTS_MAX }));
    if (secret && secret.length < ALERT_WEBHOOK_SECRET_MIN)
      return this.formError.set(translate('settings.alertsSettings.el_secreto_de_firma', { ALERT_WEBHOOK_SECRET_MIN }));
    const assetQuery = d.assetQuery.trim();
    if (d.assets.length + d.missingAssetIds.length > ALERT_ASSET_IDS_MAX)
      return this.formError.set(translate('settings.alertsSettings.como_mucho_n_assets', { max: ALERT_ASSET_IDS_MAX }));
    if (assetQuery.length > ALERT_ASSET_QUERY_MAX)
      return this.formError.set(translate('settings.alertsSettings.filtro_como_mucho', { max: ALERT_ASSET_QUERY_MAX }));
    const [issue] = assetQuery ? alertAssetQueryIssues(assetQuery) : [];
    if (issue)
      return this.formError.set(
        translate('settings.alertsSettings.filtro_no_vale_en', { raw: issue.raw, reason: SEARCH_ISSUE_LABELS[issue.kind].split(':')[0]!.toLowerCase() }),
      );
    const common = {
      name,
      kinds: d.kinds.length ? d.kinds : null,
      includeAdminOnly: d.includeAdminOnly,
      // Los elegidos que ya no existen se mantienen: quitarlos sin querer haría que el canal
      // pasara a recibir las de todos (DESIGN §10).
      assetIds:
        d.assets.length || d.missingAssetIds.length
          ? [...d.assets.map((a) => a.id), ...d.missingAssetIds]
          : null,
      assetQuery: assetQuery || null,
      enabled: d.enabled,
      ...(d.type === 'email' ? { recipients } : {}),
      ...(d.type === 'webhook' && url ? { url } : {}),
    };
    // La URL y el secreto salen del formulario en cuanto se envían.
    this.draft.url = '';
    this.draft.secret = '';
    const request = editing
      ? this.api.update(editing.id, {
          ...common,
          ...(d.clearSecret ? { secret: null } : secret ? { secret } : {}),
        })
      : this.api.create({ ...common, type: d.type, ...(secret ? { secret } : {}) });
    this.run(
      'form',
      request,
      (c) => {
        this.formOpen.set(false);
        this.messages.add({
          severity: 'success',
          summary: editing ? translate('settings.alertsSettings.canal_guardado') : translate('settings.alertsSettings.canal_creado'),
          detail: translate('settings.alertsSettings.prueba_que_llega_con', { name: c.name }),
          life: 5000,
        });
      },
      (m) => this.formError.set(m),
    );
  }

  protected test(c: AlertChannel): void {
    this.run(`${c.id}:test`, this.api.test(c.id), (r) =>
      this.messages.add(
        r.ok
          ? { severity: 'success', summary: translate('settings.alertsSettings.prueba_enviada'), detail: `${c.name}: entregada.`, life: 5000 }
          : { severity: 'error', summary: translate('settings.alertsSettings.la_prueba_fallo'), detail: `${c.name}: ${r.error}`, life: 8000 },
      ),
    );
  }

  protected remove(c: AlertChannel): void {
    this.confirm.confirm({
      header: translate('settings.alertsSettings.borrar_el_canal'),
      message: translate('settings.alertsSettings.dejara_de_recibir_alertas', { name: c.name, secretos: c.type === 'webhook' ? translate('settings.alertsSettings.y_su_url_y') : '' }),
      acceptLabel: translate('settings.alertsSettings.borrar'),
      rejectLabel: translate('settings.alertsSettings.cancelar'),
      acceptButtonProps: { severity: 'danger' },
      rejectButtonProps: { severity: 'secondary', text: true },
      accept: () =>
        this.run(`${c.id}:delete`, this.api.remove(c.id), () =>
          this.messages.add({ severity: 'success', summary: translate('settings.alertsSettings.canal_borrado'), detail: c.name, life: 4000 }),
        ),
    });
  }

  private run<T>(
    key: string,
    request: Observable<T>,
    onDone: (value: T) => void,
    onError?: (message: string) => void,
  ): void {
    this.busy.set(key);
    request.subscribe({
      next: (value) => {
        this.busy.set(null);
        onDone(value);
        this.load();
      },
      error: (err: unknown) => {
        this.busy.set(null);
        const message = apiErrorMessage(err, translate('settings.alertsSettings.no_se_pudo_completar'));
        if (onError) onError(message);
        else this.messages.add({ severity: 'error', summary: translate('settings.alertsSettings.error'), detail: message, life: 6000 });
      },
    });
  }
}

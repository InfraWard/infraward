import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe, NgTemplateOutlet } from '@angular/common';
import { Component, computed, inject, signal, type OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {
  API_TOKEN_MAX_DAYS,
  API_TOKEN_NAME_MAX,
  type ApiTokenScope,
  type ApiTokenSummary,
  type CreatedApiTokenResponse,
} from '@infraward/shared-types';
import { ConfirmationService, MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { RadioButtonModule } from '@openng/optimus-ui/radiobutton';
import { SelectModule } from '@openng/optimus-ui/select';
import { TableModule } from '@openng/optimus-ui/table';
import { TagModule } from '@openng/optimus-ui/tag';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import type { Observable } from 'rxjs';
import { API_BASE_URL } from '../../core/api/api-base-url';
import { ApiTokensApi } from '../../core/api/api-tokens-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';

const DAY_MS = 24 * 60 * 60 * 1000;

export const API_TOKEN_SCOPE_INFO: Record<ApiTokenScope, { label: string; help: string }> = {
  read: {
    get label() {
    return translate('settings.apiTokensSettings.solo_lectura');
  },
    get help() {
    return translate('settings.apiTokensSettings.solo_get_inventario_vulnerabilidades');
  },
  },
  role: {
    get label() {
    return translate('settings.apiTokensSettings.lo_que_permita_tu');
  },
    get help() {
    return translate('settings.apiTokensSettings.lo_mismo_que_puedes');
  },
  },
};

/** Fecha `aaaa-mm-dd` (para el campo de fecha) a `days` días de hoy. */
export function dateInDays(days: number, now = Date.now()): string {
  return new Date(now + days * DAY_MS).toISOString().slice(0, 10);
}

/** Caducidad elegida → ISO (al final del día elegido, hora local). */
export function expiryIso(choice: number | 'custom', customDate: string, now = Date.now()): string | null {
  if (choice !== 'custom') return new Date(now + choice * DAY_MS).toISOString();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(customDate)) return null;
  const end = new Date(`${customDate}T23:59:00`);
  if (Number.isNaN(end.getTime()) || end.getTime() <= now) return null;
  return end.getTime() > now + API_TOKEN_MAX_DAYS * DAY_MS ? null : end.toISOString();
}

/**
 * Ajustes › Tokens de API (QoL-6, DESIGN §14): los propios (crear con nombre, caducidad y alcance,
 * ver el último uso y revocar) y, con `users.manage`, los de todos. El token se enseña una sola
 * vez: la API solo guarda su hash.
 */
@Component({
  selector: 'app-api-tokens-settings',
  imports: [TranslocoPipe, 
    DatePipe,
    NgTemplateOutlet,
    FormsModule,
    ButtonModule,
    CardModule,
    DialogModule,
    InputTextModule,
    MessageModule,
    RadioButtonModule,
    SelectModule,
    TableModule,
    TagModule,
    TooltipModule,
  ],
  template: `
    <p-card styleClass="block" data-block="api-tokens">
      <ng-template #title>
        <div class="title">
          <span>{{ 'settings.apiTokensSettings.tus_tokens_de_api' | transloco }}</span>
          <p-button [label]="'settings.apiTokensSettings.nuevo_token' | transloco" icon="bi bi-key" size="small" (onClick)="openCreate()" data-action="new-token" />
        </div>
      </ng-template>
      <p class="text-muted hint">
        {{ 'settings.apiTokensSettings.para_scripts_y_herramientas' | transloco }} <code>Authorization: Bearer iwt_…</code>{{ 'settings.apiTokensSettings.caducan_siempre_como_mucho' | transloco }}
      </p>
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
      } @else {
        <ng-container *ngTemplateOutlet="tokensTable; context: { $implicit: mine(), owner: false }" />
      }
    </p-card>

    @if (auth.can('users.manage')) {
      <p-card styleClass="block" data-block="all-api-tokens">
        <ng-template #title>
          <div class="title">
            <span>{{ 'settings.apiTokensSettings.tokens_de_todos_los' | transloco }}</span>
            <p-select
              [options]="ownerOptions()"
              optionLabel="label"
              optionValue="value"
              [ngModel]="ownerFilter()"
              (ngModelChange)="ownerFilter.set($event)"
              [placeholder]="'settings.apiTokensSettings.todos_los_usuarios' | transloco"
              [showClear]="true"
              [ariaLabel]="'settings.apiTokensSettings.filtrar_por_usuario' | transloco"
              data-filter="owner"
            />
          </div>
        </ng-template>
        @if (allError(); as message) {
          <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
        } @else {
          <ng-container *ngTemplateOutlet="tokensTable; context: { $implicit: allShown(), owner: true }" />
        }
      </p-card>
    }

    <ng-template #tokensTable let-tokens let-owner="owner">
      <div class="table-scroll">
        <p-table [value]="tokens" size="small" dataKey="id" [loading]="loading()">
          <ng-template #header>
            <tr>
              @if (owner) {
                <th>{{ 'settings.apiTokensSettings.usuario' | transloco }}</th>
              }
              <th>{{ 'settings.apiTokensSettings.nombre' | transloco }}</th>
              <th style="width: 9rem">{{ 'settings.apiTokensSettings.token' | transloco }}</th>
              <th style="width: 10rem">{{ 'settings.apiTokensSettings.alcance' | transloco }}</th>
              <th style="width: 8rem">{{ 'settings.apiTokensSettings.caduca' | transloco }}</th>
              <th style="width: 11rem">{{ 'settings.apiTokensSettings.ultimo_uso' | transloco }}</th>
              <th style="width: 7rem">{{ 'settings.apiTokensSettings.estado' | transloco }}</th>
              <th style="width: 6rem"></th>
            </tr>
          </ng-template>
          <ng-template #body let-t>
            <tr [attr.data-token]="t.name" [class.inactive]="!t.active">
              @if (owner) {
                <td class="email">{{ t.user?.email }}</td>
              }
              <td>{{ t.name }}</td>
              <td><code>{{ t.prefix }}…</code></td>
              <td>
                <p-tag
                  [value]="scopeLabel(t.scope)"
                  [severity]="t.scope === 'read' ? 'secondary' : 'info'"
                  [icon]="t.scope === 'read' ? 'bi bi-eye' : 'bi bi-person-badge'"
                />
              </td>
              <td class="nowrap" [pTooltip]="(t.expiresAt | date: 'medium') ?? undefined">{{ t.expiresAt | date: 'd MMM y' }}</td>
              <td class="nowrap">
                @if (t.lastUsedAt) {
                  <span [pTooltip]="t.lastUsedIp ? ('settings.apiTokensSettings.desde' | transloco) + t.lastUsedIp : undefined">{{ t.lastUsedAt | date: 'short' }}</span>
                } @else {
                  <span class="text-muted">{{ 'settings.apiTokensSettings.nunca' | transloco }}</span>
                }
              </td>
              <td>
                @if (t.revokedAt) {
                  <p-tag [value]="'settings.apiTokensSettings.revocado' | transloco" severity="danger" [pTooltip]="(t.revokedAt | date: 'medium') ?? undefined" />
                } @else if (!t.active) {
                  <p-tag [value]="'settings.apiTokensSettings.caducado' | transloco" severity="warn" />
                } @else {
                  <p-tag [value]="'settings.apiTokensSettings.vigente' | transloco" severity="success" />
                }
              </td>
              <td class="row-actions">
                @if (t.active) {
                  <p-button
                    [label]="'settings.apiTokensSettings.revocar' | transloco"
                    severity="danger"
                    [text]="true"
                    size="small"
                    (onClick)="confirmRevoke(t, owner)"
                    data-action="revoke-token"
                  />
                }
              </td>
            </tr>
          </ng-template>
          <ng-template #emptymessage>
            <tr>
              <td [attr.colspan]="owner ? 8 : 7" class="text-muted">
                {{ owner ? ('settings.apiTokensSettings.nadie_tiene_tokens' | transloco) : ('settings.apiTokensSettings.aun_no_tienes_tokens' | transloco) }}
              </td>
            </tr>
          </ng-template>
        </p-table>
      </div>
    </ng-template>

    <p-dialog [header]="'settings.apiTokensSettings.nuevo_token_de_api' | transloco" [visible]="formOpen()" (visibleChange)="formOpen.set($event)"
      [modal]="true" [style]="{ width: 'min(32rem, 95vw)' }" data-dialog="new-token">
      <div class="form">
        <label for="token-name">{{ 'settings.apiTokensSettings.nombre' | transloco }}</label>
        <input pInputText id="token-name" [(ngModel)]="name" [maxlength]="nameMax"
          [placeholder]="'settings.apiTokensSettings.para_que_es_script' | transloco" autocomplete="off" data-field="name" />
        <label for="token-expiry">{{ 'settings.apiTokensSettings.caduca' | transloco }}</label>
        <p-select inputId="token-expiry" [options]="expiryOptions" optionLabel="label" optionValue="value"
          [(ngModel)]="expiry" appendTo="body" data-field="expiry" />
        @if (expiry === 'custom') {
          <input pInputText type="date" [attr.aria-label]="'settings.apiTokensSettings.fecha_de_caducidad' | transloco" [(ngModel)]="customDate"
            [min]="minDate" [max]="maxDate" data-field="date" />
        }
        <span class="label">{{ 'settings.apiTokensSettings.alcance' | transloco }}</span>
        @for (scope of scopes; track scope) {
          <div class="radio">
            <p-radiobutton [inputId]="'scope-' + scope" name="scope" [value]="scope" [(ngModel)]="scope_" />
            <label [for]="'scope-' + scope">
              <strong>{{ scopeInfo[scope].label }}</strong>
              <small class="text-muted">{{ scopeInfo[scope].help }}</small>
            </label>
          </div>
        }
      </div>
      @if (formError(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle" styleClass="mt">{{ message }}</p-message>
      }
      <ng-template #footer>
        <p-button [label]="'settings.apiTokensSettings.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="formOpen.set(false)" />
        <p-button [label]="'settings.apiTokensSettings.crear' | transloco" icon="bi bi-check-lg" [loading]="busy()" (onClick)="create()" data-action="create-token" />
      </ng-template>
    </p-dialog>

    <p-dialog [header]="'settings.apiTokensSettings.token_creado' | transloco" [visible]="!!issued()" (visibleChange)="!$event && issued.set(null)"
      [modal]="true" [style]="{ width: 'min(36rem, 95vw)' }" data-dialog="issued-token">
      @if (issued(); as t) {
        <p>{{ 'settings.apiTokensSettings.token' | transloco }} <strong>{{ t.token.name }}</strong> {{ 'settings.apiTokensSettings.caduca_el' | transloco: { toLowerCase: scopeInfo[t.token.scope].label.toLowerCase(), expiresAt: (t.token.expiresAt | date: 'd MMM y') } }}</p>
        <div class="secret">
          <code data-issued-token>{{ t.secret }}</code>
          <p-button icon="bi bi-clipboard" size="small" severity="secondary" [text]="true"
            [ariaLabel]="copied() ? ('settings.apiTokensSettings.copiado' | transloco) : ('settings.apiTokensSettings.copiar' | transloco)" [pTooltip]="copied() ? ('settings.apiTokensSettings.copiado' | transloco) : ('settings.apiTokensSettings.copiar' | transloco)"
            (onClick)="copy(t.secret)" data-action="copy" />
        </div>
        <p-message severity="warn" icon="bi bi-eye-slash">
          {{ 'settings.apiTokensSettings.solo_se_muestra_ahora' | transloco }}
        </p-message>
        <p class="label">{{ 'settings.apiTokensSettings.pruebalo' | transloco }}</p>
        <pre class="example"><code>curl -H "Authorization: Bearer $INFRAWARD_TOKEN" {{ apiUrl }}/assets/tree</code></pre>
      }
      <ng-template #footer>
        <p-button [label]="'settings.apiTokensSettings.hecho' | transloco" (onClick)="issued.set(null)" data-action="close-issued" />
      </ng-template>
    </p-dialog>
  `,
  styles: `
    :host {
      display: grid;
      /* Sin minmax(0, …) la columna crece con la tabla y la página se desborda en el móvil. */
      grid-template-columns: minmax(0, 1fr);
      gap: 1rem;
    }
    .title {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
      justify-content: space-between;
    }
    .hint {
      margin: 0 0 0.75rem;
      overflow-wrap: anywhere;
    }
    .email {
      overflow-wrap: break-word;
      min-width: 10rem;
    }
    .nowrap {
      white-space: nowrap;
    }
    tr.inactive td:not(.row-actions) {
      opacity: 0.6;
    }
    .row-actions {
      white-space: nowrap;
      text-align: right;
    }
    .form {
      display: grid;
      gap: 0.4rem;
    }
    .form label,
    .label {
      font-weight: 600;
      margin-top: 0.5rem;
    }
    .radio {
      display: flex;
      gap: 0.5rem;
      align-items: flex-start;
    }
    .radio label {
      display: grid;
      gap: 0.1rem;
      margin-top: 0;
      font-weight: normal;
    }
    :host ::ng-deep .form .p-select {
      width: 100%;
    }
    :host ::ng-deep .mt {
      margin-top: 0.75rem;
    }
    .secret {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      margin-bottom: 1rem;
    }
    .secret code {
      font-size: 0.95rem;
      padding: 0.5rem 0.75rem;
      border-radius: 6px;
      background: var(--p-content-hover-background);
      overflow-wrap: anywhere;
      user-select: all;
    }
    .example {
      margin: 0.25rem 0 0;
      padding: 0.5rem 0.75rem;
      overflow-x: auto;
      border-radius: 6px;
      background: var(--p-app-code-background);
      font-size: 0.8rem;
    }
  `,
})
export class ApiTokensSettings implements OnInit {
  private readonly api = inject(ApiTokensApi);
  private readonly messages = inject(MessageService);
  private readonly confirm = inject(ConfirmationService);
  protected readonly auth = inject(AuthService);
  protected readonly apiUrl = `${globalThis.location?.origin ?? ''}${inject(API_BASE_URL)}`;

  protected readonly scopeInfo = API_TOKEN_SCOPE_INFO;
  protected readonly scopes: ApiTokenScope[] = ['read', 'role'];
  protected readonly nameMax = API_TOKEN_NAME_MAX;
  protected readonly expiryOptions = [
    { label: translate('settings.apiTokensSettings.7_dias'), value: 7 },
    { label: translate('settings.apiTokensSettings.30_dias'), value: 30 },
    { label: translate('settings.apiTokensSettings.90_dias'), value: 90 },
    { label: translate('settings.apiTokensSettings.1_ano'), value: API_TOKEN_MAX_DAYS },
    { label: translate('settings.apiTokensSettings.otra_fecha'), value: 'custom' },
  ];
  protected readonly minDate = dateInDays(1);
  protected readonly maxDate = dateInDays(API_TOKEN_MAX_DAYS - 1);

  protected readonly mine = signal<ApiTokenSummary[]>([]);
  protected readonly all = signal<ApiTokenSummary[]>([]);
  protected readonly loading = signal(true);
  protected readonly error = signal<string | null>(null);
  protected readonly allError = signal<string | null>(null);
  protected readonly ownerFilter = signal<string | null>(null);
  protected readonly ownerOptions = computed(() => {
    const seen = new Map<string, string>();
    for (const t of this.all()) if (t.user) seen.set(t.user.id, t.user.email);
    return [...seen].map(([value, label]) => ({ value, label }));
  });
  protected readonly allShown = computed(() => {
    const owner = this.ownerFilter();
    return owner ? this.all().filter((t) => t.user?.id === owner) : this.all();
  });

  protected readonly formOpen = signal(false);
  protected readonly formError = signal<string | null>(null);
  protected readonly busy = signal(false);
  protected name = '';
  protected expiry: number | 'custom' = 30;
  protected customDate = dateInDays(30);
  protected scope_: ApiTokenScope = 'read';
  protected readonly issued = signal<CreatedApiTokenResponse | null>(null);
  protected readonly copied = signal(false);

  ngOnInit(): void {
    this.load();
  }

  private load(): void {
    this.api.mine().subscribe({
      next: (tokens) => {
        this.mine.set(tokens);
        this.loading.set(false);
        this.error.set(null);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        this.error.set(apiErrorMessage(err, translate('settings.apiTokensSettings.no_se_pudieron_cargar')));
      },
    });
    if (this.auth.can('users.manage'))
      this.api.all().subscribe({
        next: (tokens) => {
          this.all.set(tokens);
          this.allError.set(null);
        },
        error: (err: unknown) =>
          this.allError.set(apiErrorMessage(err, translate('settings.apiTokensSettings.no_se_pudieron_cargar_2'))),
      });
  }

  protected scopeLabel(scope: ApiTokenScope): string {
    return API_TOKEN_SCOPE_INFO[scope].label;
  }

  protected openCreate(): void {
    this.name = '';
    this.expiry = 30;
    this.customDate = dateInDays(30);
    this.scope_ = 'read';
    this.formError.set(null);
    this.formOpen.set(true);
  }

  protected create(): void {
    const name = this.name.trim();
    if (!name) {
      this.formError.set(translate('settings.apiTokensSettings.ponle_un_nombre_para'));
      return;
    }
    const expiresAt = expiryIso(this.expiry, this.customDate);
    if (!expiresAt) {
      this.formError.set(translate('settings.apiTokensSettings.elige_una_fecha_entre', { API_TOKEN_MAX_DAYS }));
      return;
    }
    this.busy.set(true);
    this.api.create({ name, scope: this.scope_, expiresAt }).subscribe({
      next: (res) => {
        this.busy.set(false);
        this.formOpen.set(false);
        this.copied.set(false);
        this.issued.set(res);
        this.load();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.formError.set(apiErrorMessage(err, translate('settings.apiTokensSettings.no_se_pudo_crear')));
      },
    });
  }

  protected confirmRevoke(token: ApiTokenSummary, asAdmin: boolean): void {
    const whose = asAdmin && token.user ? translate('settings.apiTokensSettings.de', { email: token.user.email }) : '';
    this.confirm.confirm({
      header: translate('settings.apiTokensSettings.revocar_2', { name: token.name, whose }),
      message: translate('settings.apiTokensSettings.deja_de_valer_al'),
      icon: 'bi bi-key',
      acceptLabel: translate('settings.apiTokensSettings.revocar'),
      rejectLabel: translate('settings.apiTokensSettings.cancelar'),
      acceptButtonProps: { severity: 'danger' },
      rejectButtonProps: { severity: 'secondary', text: true },
      accept: () => {
        const own = !asAdmin || token.user?.id === this.auth.user()?.id;
        this.run(own ? this.api.revokeMine(token.id) : this.api.revoke(token.id), translate('settings.apiTokensSettings.token_revocado'));
      },
    });
  }

  private run(request: Observable<unknown>, summary: string): void {
    request.subscribe({
      next: () => {
        this.messages.add({ severity: 'success', summary, life: 4000 });
        this.load();
      },
      error: (err: unknown) =>
        this.messages.add({
          severity: 'error',
          summary: apiErrorMessage(err, translate('settings.apiTokensSettings.no_se_pudo_revocar')),
          life: 6000,
        }),
    });
  }

  protected async copy(value: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      this.copied.set(true);
    } catch {
      // Sin permiso de portapapeles: se puede seleccionar a mano (user-select: all).
    }
  }
}

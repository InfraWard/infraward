import { plural } from '../../core/i18n/i18n';
import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, inject, signal, type OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import {
  CONNECTOR_TOKEN_MAX_LENGTH,
  CONNECTOR_TOKEN_MIN_LENGTH,
  DOMAIN_PROVIDERS,
  type Connector,
  type ConnectorVerification,
  type DomainProviderInfo,
  type DomainProviderKind,
} from '@infraward/shared-types';
import { ConfirmationService, MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { TagModule } from '@openng/optimus-ui/tag';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import type { Observable } from 'rxjs';
import { DomainsApi } from '../../core/api/domains-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';

/**
 * Ajustes > Conectores (`connectors.write`, DESIGN §13): proveedores de dominios, sacados del
 * catálogo `DOMAIN_PROVIDERS` (añadir uno no toca esta pantalla); varios conectores del mismo
 * proveedor = varias cuentas o tokens. El token solo
 * se escribe aquí (campo de contraseña), viaja una vez a la API, que lo guarda en el proveedor de
 * secretos, y no vuelve a salir: la web nunca lo muestra ni lo guarda.
 */
@Component({
  selector: 'app-connectors-settings',
  imports: [TranslocoPipe, 
    DatePipe,
    FormsModule,
    RouterLink,
    ButtonModule,
    CardModule,
    DialogModule,
    InputTextModule,
    MessageModule,
    TagModule,
    TooltipModule,
  ],
  template: `
    <p-card styleClass="block" data-block="connectors">
      <ng-template #title>
        <div class="title">
          <span>{{ 'settings.connectorsSettings.conectores_de_dominios' | transloco }}</span>
          <p-button [label]="'settings.connectorsSettings.nuevo_conector' | transloco" icon="bi bi-plus-lg" size="small"
            (onClick)="openCreate()" data-action="new-connector" />
        </div>
      </ng-template>
      <p class="text-muted intro">
        {{ 'settings.connectorsSettings.inventaria_tus_dominios_y' | transloco }}
      </p>
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
      } @else if (loading()) {
        <p class="text-muted">{{ 'settings.connectorsSettings.cargando' | transloco }}</p>
      } @else {
        <ul class="connectors">
          @for (c of connectors(); track c.id) {
            <li [attr.data-connector]="c.name">
              <div class="head">
                <a [routerLink]="['/assets', c.id]" class="name">
                  <i class="bi {{ info(c.kind).icon }}" aria-hidden="true"></i> {{ c.name }}
                </a>
                <p-tag [value]="info(c.kind).label" severity="secondary" data-provider-kind />
                @if (c.verify; as v) {
                  @if (v.ok) {
                    <p-tag [value]="'settings.connectorsSettings.token_valido' | transloco" severity="success" icon="bi bi-check-circle" data-verify="ok" />
                  } @else {
                    <p-tag [value]="'settings.connectorsSettings.token_no_valido' | transloco" severity="danger" icon="bi bi-x-circle" data-verify="error" />
                  }
                } @else {
                  <p-tag [value]="'settings.connectorsSettings.sin_probar' | transloco" severity="warn" icon="bi bi-hourglass-split" />
                }
              </div>
              <dl class="facts">
                <div><dt>{{ 'settings.connectorsSettings.dominios' | transloco }}</dt><dd>{{ c.domains }}</dd></div>
                <div><dt>{{ 'settings.connectorsSettings.registros' | transloco }}</dt><dd>{{ c.records }}</dd></div>
                <div><dt>{{ 'settings.connectorsSettings.token' | transloco }}</dt><dd>
                  @if (c.hasToken) {
                    {{ 'settings.connectorsSettings.guardado_en' | transloco }} <code>{{ c.secretProvider }}</code>
                  } @else {
                    —
                  }
                </dd></div>
                <div><dt>{{ 'settings.connectorsSettings.ultima_sincronizacion' | transloco }}</dt><dd>
                  @if (c.lastSync; as s) {
                    {{ s.at | date: 'short' }}@if (!s.complete) { <span class="warn"> {{ 'settings.connectorsSettings.parcial' | transloco }}</span> }
                  } @else {
                    {{ 'settings.connectorsSettings.nunca' | transloco }}
                  }
                </dd></div>
              </dl>
              @if (c.verify; as v) {
                @if (!v.ok) {
                  <p-message severity="error" icon="bi bi-exclamation-triangle" data-verify-error>
                    {{ v.error }}
                  </p-message>
                }
                @for (w of v.warnings; track w) {
                  <p-message severity="warn" icon="bi bi-exclamation-circle">{{ w }}</p-message>
                }
              }
              <div class="actions">
                <p-button [label]="'settings.connectorsSettings.probar' | transloco" icon="bi bi-plug" size="small" severity="secondary"
                  [loading]="busy() === c.id + ':test'" (onClick)="test(c)" data-action="test" />
                @if (auth.can('assets.operate')) {
                  <p-button [label]="'settings.connectorsSettings.sincronizar' | transloco" icon="bi bi-arrow-repeat" size="small" severity="secondary"
                    [disabled]="!c.verify?.ok" [loading]="busy() === c.id + ':sync'" (onClick)="sync(c)"
                    data-action="sync" />
                }
                <p-button [label]="'settings.connectorsSettings.reemplazar_token' | transloco" icon="bi bi-key" size="small" severity="secondary" [text]="true"
                  (onClick)="openReplace(c)" data-action="replace-token" />
                <p-button [label]="'settings.connectorsSettings.dar_de_baja' | transloco" icon="bi bi-trash" size="small" severity="danger" [text]="true"
                  (onClick)="remove(c)" data-action="delete-connector" />
              </div>
            </li>
          } @empty {
            <li class="text-muted empty">{{ 'settings.connectorsSettings.aun_no_hay_conectores' | transloco }}</li>
          }
        </ul>
      }
    </p-card>

    <p-dialog [header]="replacing() ? ('settings.connectorsSettings.reemplazar_el_token_de' | transloco) + replacing()!.name : ('settings.connectorsSettings.nuevo_conector_de_dominios' | transloco)"
      [visible]="formOpen()" (visibleChange)="formOpen.set($event)" [modal]="true"
      [style]="{ width: 'min(34rem, 95vw)' }" data-dialog="connector">
      <form class="form" (ngSubmit)="save()">
        @if (!replacing()) {
          <span class="label" id="connector-kind">{{ 'settings.connectorsSettings.proveedor' | transloco }}</span>
          <div class="kinds" role="radiogroup" aria-labelledby="connector-kind">
            @for (p of providers; track p.kind) {
              <button type="button" class="kind" role="radio" [attr.aria-checked]="draft.kind === p.kind"
                [class.selected]="draft.kind === p.kind" (click)="draft.kind = p.kind" [attr.data-kind]="p.kind">
                <i class="bi {{ p.icon }}" aria-hidden="true"></i>
                <span><strong>{{ p.label }}</strong><small>{{ p.description }}</small></span>
              </button>
            }
          </div>
          <label for="connector-name">{{ 'settings.connectorsSettings.nombre' | transloco }}</label>
          <input pInputText id="connector-name" name="name" autocomplete="off" maxlength="100"
            [(ngModel)]="draft.name" [placeholder]="selected().label + ('settings.connectorsSettings.produccion' | transloco)" />
        }
        <label for="connector-token">{{ selected().credentialLabel }}</label>
        <input pInputText id="connector-token" name="token" type="password" autocomplete="off"
          spellcheck="false" [maxlength]="maxToken" [(ngModel)]="draft.token" data-field="token" />
        <small class="text-muted" data-token-help>
          {{ 'settings.connectorsSettings.crealo_en_de' | transloco: { label: selected().label, credentialWhere: selected().credentialWhere } }} <strong>{{ 'settings.connectorsSettings.solo_lectura' | transloco }}</strong>{{ 'settings.connectorsSettings.con' | transloco }}
          @for (perm of selected().permissions; track perm; let last = $last) {
            <code>{{ perm }}</code>{{ last ? '' : ' y ' }}
          }
          {{ 'settings.connectorsSettings.sobre_lo_que_quieras' | transloco }}<a [href]="selected().docsUrl" target="_blank" rel="noopener noreferrer">{{ 'settings.connectorsSettings.como' | transloco }}</a>{{ 'settings.connectorsSettings.se_guarda_en_el' | transloco }}
        </small>
        @if (formError(); as message) {
          <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
        }
        <button type="submit" hidden></button>
      </form>
      <ng-template #footer>
        <p-button [label]="'settings.connectorsSettings.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="formOpen.set(false)" />
        <p-button [label]="replacing() ? ('settings.connectorsSettings.guardar_y_probar' | transloco) : ('settings.connectorsSettings.crear_y_probar' | transloco)" icon="bi bi-check-lg"
          [loading]="busy() === 'form'" (onClick)="save()" data-action="save-connector" />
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
    .connectors {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 1rem;
    }
    .connectors > li:not(.empty) {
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
    .warn {
      color: var(--p-app-warn-color);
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
    .form label, .form .label {
      font-weight: 600;
      margin-top: 0.5rem;
    }
    .kinds {
      display: grid;
      gap: 0.5rem;
    }
    .kind {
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
    .kind i {
      font-size: 1.25rem;
    }
    .kind small {
      display: block;
      color: var(--p-text-muted-color);
    }
    .kind.selected {
      border-color: var(--p-primary-color);
      box-shadow: inset 0 0 0 1px var(--p-primary-color);
    }
    .form small {
      display: block;
      line-height: 1.45;
    }
  `,
})
export class ConnectorsSettings implements OnInit {
  private readonly api = inject(DomainsApi);
  private readonly messages = inject(MessageService);
  private readonly confirm = inject(ConfirmationService);
  protected readonly auth = inject(AuthService);
  protected readonly maxToken = CONNECTOR_TOKEN_MAX_LENGTH;

  protected readonly connectors = signal<Connector[]>([]);
  protected readonly loading = signal(true);
  protected readonly error = signal<string | null>(null);
  /** Qué está en curso: `form`, `<id>:test` o `<id>:sync`. */
  protected readonly busy = signal<string | null>(null);
  protected readonly formOpen = signal(false);
  protected readonly replacing = signal<Connector | null>(null);
  protected readonly formError = signal<string | null>(null);
  protected readonly providers: DomainProviderInfo[] = Object.values(DOMAIN_PROVIDERS);
  protected draft: { kind: DomainProviderKind; name: string; token: string } = {
    kind: 'cloudflare',
    name: '',
    token: '',
  };

  protected info(kind: DomainProviderKind): DomainProviderInfo {
    return DOMAIN_PROVIDERS[kind] ?? DOMAIN_PROVIDERS.cloudflare;
  }

  /** Proveedor del alta (o del conector cuyo token se reemplaza). */
  protected selected(): DomainProviderInfo {
    return this.info(this.replacing()?.kind ?? this.draft.kind);
  }

  ngOnInit(): void {
    this.load();
  }

  private load(): void {
    this.api.connectors().subscribe({
      next: (list) => {
        this.connectors.set(list);
        this.loading.set(false);
      },
      error: (err: unknown) => {
        this.loading.set(false);
        this.error.set(apiErrorMessage(err, translate('settings.connectorsSettings.no_se_pudieron_cargar')));
      },
    });
  }

  protected openCreate(): void {
    this.replacing.set(null);
    this.draft = { kind: this.providers[0].kind, name: '', token: '' };
    this.formError.set(null);
    this.formOpen.set(true);
  }

  protected openReplace(c: Connector): void {
    this.replacing.set(c);
    this.draft = { kind: c.kind, name: c.name, token: '' };
    this.formError.set(null);
    this.formOpen.set(true);
  }

  protected save(): void {
    if (this.busy() === 'form') return;
    const name = this.draft.name.trim();
    const token = this.draft.token.trim();
    const replacing = this.replacing();
    if (!replacing && !name) return this.formError.set(translate('settings.connectorsSettings.escribe_un_nombre'));
    if (token.length < CONNECTOR_TOKEN_MIN_LENGTH)
      return this.formError.set(translate('settings.connectorsSettings.pega_el_token_completo'));
    // El token sale del formulario en cuanto se envía.
    this.draft.token = '';
    const request = replacing
      ? this.api.replaceToken(replacing.id, token)
      : this.api.createConnector({ kind: this.draft.kind, name, apiToken: token });
    this.run('form', request, (c) => {
      this.formOpen.set(false);
      this.announce(c.verify, c.name, !replacing);
    }, (m) => this.formError.set(m));
  }

  protected test(c: Connector): void {
    this.run(`${c.id}:test`, this.api.testConnector(c.id), ({ verify }) =>
      this.announce(verify, c.name, false),
    );
  }

  protected sync(c: Connector): void {
    this.run(`${c.id}:sync`, this.api.syncConnector(c.id), () =>
      this.messages.add({
        severity: 'info',
        summary: translate('settings.connectorsSettings.sincronizacion_en_cola'),
        detail: translate('settings.connectorsSettings.sigue_su_progreso_en', { name: c.name }),
        life: 4000,
      }),
    );
  }

  protected remove(c: Connector): void {
    this.confirm.confirm({
      header: translate('settings.connectorsSettings.dar_de_baja_el'),
      message: translate('settings.connectorsSettings.sus_dominios_y_sus', { name: c.name, domains: c.domains, records: c.records }),
      acceptLabel: translate('settings.connectorsSettings.dar_de_baja'),
      rejectLabel: translate('settings.connectorsSettings.cancelar'),
      acceptButtonProps: { severity: 'danger' },
      rejectButtonProps: { severity: 'secondary', text: true },
      accept: () =>
        this.run(`${c.id}:delete`, this.api.deleteConnector(c.id), () =>
          this.messages.add({
            severity: 'success',
            summary: translate('settings.connectorsSettings.conector_dado_de_baja'),
            detail: `${c.name}: token borrado`,
            life: 4000,
          }),
        ),
    });
  }

  private announce(
    verify: ConnectorVerification | null,
    name: string,
    created: boolean,
  ): void {
    if (!verify)
      this.messages.add({
        severity: 'warn',
        summary: translate('settings.connectorsSettings.sin_respuesta_del_worker'),
        detail: translate('settings.connectorsSettings.testLater', { name }),
        life: 6000,
      });
    else if (verify.ok)
      this.messages.add({
        severity: 'success',
        summary: translate('settings.connectorsSettings.token_valido'),
        detail: translate(created ? 'settings.connectorsSettings.zonesQueued' : 'settings.connectorsSettings.zones', { name, zones: plural('settings.connectorsSettings.zoneCount', verify.zones) }),
        life: 5000,
      });
    else
      this.messages.add({
        severity: 'error',
        summary: translate('settings.connectorsSettings.token_no_valido'),
        detail: `${name}: ${verify.error}`,
        life: 8000,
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
        const message = apiErrorMessage(err, translate('settings.connectorsSettings.no_se_pudo_completar'));
        if (onError) onError(message);
        else this.messages.add({ severity: 'error', summary: translate('settings.connectorsSettings.error'), detail: message, life: 6000 });
      },
    });
  }
}

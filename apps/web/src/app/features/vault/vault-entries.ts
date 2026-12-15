import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, computed, effect, inject, input, signal, untracked } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import {
  VAULT_ENTRY_KIND_LABELS,
  VAULT_ENTRY_KINDS,
  VAULT_NAME_MAX,
  VAULT_NOTES_MAX,
  VAULT_ROTATION_DAYS_MAX,
  VAULT_ROTATION_DAYS_MIN,
  VAULT_URL_MAX,
  VAULT_USERNAME_MAX,
  type AssetSummary,
  type VaultEntry,
  type VaultEntryKind,
  type VaultVersion,
} from '@infraward/shared-types';
import { ConfirmationService, MessageService, type MenuItem } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CheckboxModule } from '@openng/optimus-ui/checkbox';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { InputNumberModule } from '@openng/optimus-ui/inputnumber';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MenuModule } from '@openng/optimus-ui/menu';
import { MessageModule } from '@openng/optimus-ui/message';
import { SelectModule } from '@openng/optimus-ui/select';
import { TableModule } from '@openng/optimus-ui/table';
import { TagModule } from '@openng/optimus-ui/tag';
import { TextareaModule } from '@openng/optimus-ui/textarea';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import type { Observable } from 'rxjs';
import { VaultApi } from '../../core/api/vault-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';
import { AssetPicker } from '../../shared/asset-picker';
import { VaultRevealDialog } from './vault-reveal-dialog';
import { VaultSecretField } from './vault-secret-field';

export const VAULT_KIND_ICONS: Record<VaultEntryKind, string> = {
  console: 'bi-terminal',
  web: 'bi-globe2',
  ipmi: 'bi-cpu',
  other: 'bi-key',
};

const ORIGIN_LABELS: Record<VaultVersion['origin'], string> = {
  get created() {
    return translate('vault.entries.creada');
  },
  get replaced() {
    return translate('vault.entries.sustituida');
  },
  get restored() {
    return translate('vault.entries.restaurada');
  },
};

/** Tipos de asset a los que se puede asociar una credencial. */
const ASSET_TYPES = ['server', 'vm', 'lxc', 'container', 'database', 'domain'] as const;

interface EntryForm {
  kind: VaultEntryKind;
  name: string;
  username: string;
  url: string;
  notes: string;
  rotationDays: number | null;
  asset: { id: string; name: string; roles: string[] } | null;
  secret: string;
  /** Al crear: la contraseña es nueva (cuenta como rotada hoy). */
  freshSecret: boolean;
}

function emptyForm(asset: EntryForm['asset']): EntryForm {
  return {
    kind: 'console',
    name: '',
    username: '',
    url: '',
    notes: '',
    rotationDays: null,
    asset,
    secret: '',
    freshSecret: true,
  };
}

/** Días hasta (o desde) una fecha, para el estado de la rotación. */
function daysFrom(iso: string | null, now = Date.now()): number {
  return iso ? Math.round((new Date(iso).getTime() - now) / 86_400_000) : 0;
}

/**
 * Credenciales de la caja fuerte (QoL-7): de un asset (pestaña de su ficha) o de todo el
 * inventario (página `/vault`). Gestionar (`vault.manage`) nunca enseña valores; «Revelar» y
 * restaurar versiones, solo los admins (`vault.admin`) y con reautenticación reciente.
 */
@Component({
  selector: 'app-vault-entries',
  imports: [TranslocoPipe, 
    DatePipe,
    FormsModule,
    RouterLink,
    AssetPicker,
    ButtonModule,
    CheckboxModule,
    DialogModule,
    InputNumberModule,
    InputTextModule,
    MenuModule,
    MessageModule,
    SelectModule,
    TableModule,
    TagModule,
    TextareaModule,
    TooltipModule,
    VaultRevealDialog,
    VaultSecretField,
  ],
  template: `
    <div class="toolbar">
      @if (!assetId()) {
        <span class="search">
          <i class="bi bi-search" aria-hidden="true"></i>
          <input
            pInputText
            type="search"
            [placeholder]="'vault.entries.buscar_por_nombre_usuario' | transloco"
            [attr.aria-label]="'vault.entries.buscar_credenciales' | transloco"
            [ngModel]="query()"
            (ngModelChange)="query.set($event)"
            data-field="search"
          />
        </span>
      }
      <p-button
        [label]="trash() ? ('vault.entries.volver_a_las_vigentes' | transloco) : ('vault.entries.papelera' | transloco)"
        [icon]="trash() ? 'bi bi-arrow-left' : 'bi bi-trash3'"
        severity="secondary"
        [text]="true"
        size="small"
        (onClick)="trash.set(!trash())"
        data-action="toggle-trash"
      />
      <span class="grow"></span>
      @if (!trash()) {
        <p-button
          [label]="'vault.entries.nueva_credencial' | transloco"
          icon="bi bi-plus-lg"
          size="small"
          (onClick)="openCreate()"
          data-action="new-entry"
        />
      }
    </div>

    @if (error(); as message) {
      <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
    } @else {
      @if (overdue() > 0 && !trash() && !assetId()) {
        <p-message severity="warn" icon="bi bi-clock-history" styleClass="mb" data-block="overdue">
          {{ 'vault.entries.su_plazo_de_rotacion' | transloco: { overdue: overdue(), credencial_ha_superado: (overdue() === 1 ? ('vault.entries.credencial_ha_superado' | transloco) : ('vault.entries.credenciales_han_superado' | transloco)) } }}
        </p-message>
      }
      <div class="table-scroll">
        <p-table [value]="entries()" size="small" dataKey="id" [loading]="loading()">
          <ng-template #header>
            <tr>
              <th>{{ 'vault.entries.credencial' | transloco }}</th>
              @if (!assetId()) {
                <th>{{ 'vault.entries.asset' | transloco }}</th>
              }
              <th>{{ 'vault.entries.usuario' | transloco }}</th>
              <th class="hide-sm">URL</th>
              <th>{{ trash() ? ('vault.entries.se_destruye' | transloco) : ('vault.entries.rotacion' | transloco) }}</th>
              <th></th>
            </tr>
          </ng-template>
          <ng-template #body let-e>
            <tr [attr.data-entry]="e.name">
              <td>
                <div class="name">
                  <i class="bi {{ kindIcons[e.kind] }}" aria-hidden="true"></i>
                  <span>{{ e.name }}</span>
                </div>
                <small class="text-muted">
                  {{ kindLabels[e.kind] }}
                  @if (!e.hasSecret) {
                    {{ 'vault.entries.sin_secreto' | transloco }}
                  } @else {
                    · v{{ e.currentVersion }}
                  }
                </small>
              </td>
              @if (!assetId()) {
                <td>
                  @if (e.asset) {
                    <a [routerLink]="['/assets', e.asset.id]" [queryParams]="{ tab: 'credentials' }">{{ e.asset.name }}</a>
                  } @else {
                    <span class="text-muted">{{ 'vault.entries.suelta' | transloco }}</span>
                  }
                </td>
              }
              <td class="user">
                @if (e.username) {
                  <code>{{ e.username }}</code>
                } @else {
                  <span class="text-muted">—</span>
                }
              </td>
              <td class="hide-sm url">
                @if (e.url) {
                  <a [href]="safeUrl(e.url)" target="_blank" rel="noopener noreferrer">{{ e.url }}</a>
                }
              </td>
              <td class="nowrap">
                @if (trash()) {
                  <span [pTooltip]="('vault.entries.borrada_por' | transloco) + (e.deletedBy ?? '—')">{{ e.purgeAt | date: 'd MMM y' }}</span>
                } @else {
                  @switch (e.rotationState) {
                    @case ('overdue') {
                      <p-tag severity="danger" icon="bi bi-exclamation-circle" [value]="'vault.entries.vencida' | transloco"
                        [pTooltip]="('vault.entries.vencio_el' | transloco) + (e.rotationDueAt | date: 'd MMM y') + ('vault.entries.plazo_de' | transloco) + e.effectiveRotationDays + ('vault.entries.dias' | transloco)" />
                    }
                    @case ('ok') {
                      <p-tag severity="success" [value]="'vault.entries.al_dia' | transloco"
                        [pTooltip]="('vault.entries.rotada_el' | transloco) + (e.lastRotatedAt | date: 'd MMM y') + ('vault.entries.vence_en' | transloco) + days(e.rotationDueAt) + ('vault.entries.dias_2' | transloco)" />
                    }
                    @default {
                      <p-tag severity="secondary" [value]="'vault.entries.sin_fecha' | transloco" [pTooltip]="'vault.entries.no_consta_cuando_se' | transloco" />
                    }
                  }
                }
              </td>
              <td class="row-actions">
                @if (trash()) {
                  <p-button [label]="'vault.entries.recuperar' | transloco" icon="bi bi-arrow-counterclockwise" size="small" [text]="true"
                    (onClick)="restore(e.id)" data-action="restore-entry" />
                } @else {
                  @if (canReveal && e.hasSecret) {
                    <p-button [label]="'vault.entries.revelar' | transloco" icon="bi bi-eye" size="small" severity="warn" [outlined]="true"
                      (onClick)="revealing.set(e)" data-action="reveal" />
                  }
                  <p-button icon="bi bi-three-dots-vertical" size="small" severity="secondary" [text]="true"
                    [ariaLabel]="'vault.entries.mas_acciones' | transloco" (onClick)="openMenu(menu, $event, e)" data-action="entry-menu" />
                }
              </td>
            </tr>
          </ng-template>
          <ng-template #emptymessage>
            <tr>
              <td [attr.colspan]="assetId() ? 5 : 6" class="text-muted">
                {{ trash() ? ('vault.entries.la_papelera_esta_vacia' | transloco) : ('vault.entries.aun_no_hay_credenciales' | transloco) }}
              </td>
            </tr>
          </ng-template>
        </p-table>
      </div>
    }
    <p-menu #menu [model]="menuItems()" [popup]="true" appendTo="body" />

    <!-- Alta y edición -->
    <p-dialog
      [header]="editing() ? ('vault.entries.editar_credencial' | transloco) : ('vault.entries.nueva_credencial' | transloco)"
      [visible]="formOpen()"
      (visibleChange)="formOpen.set($event)"
      [modal]="true"
      [style]="{ width: 'min(36rem, 95vw)' }"
      data-dialog="entry"
    >
      <div class="form">
        <label for="vault-kind">{{ 'vault.entries.tipo' | transloco }}</label>
        <p-select inputId="vault-kind" [options]="kindOptions" optionLabel="label" optionValue="value"
          [(ngModel)]="form.kind" appendTo="body" data-field="kind" />
        <label for="vault-name">{{ 'vault.entries.nombre' | transloco }}</label>
        <input pInputText id="vault-name" [(ngModel)]="form.name" [maxlength]="limits.name"
          [placeholder]="'vault.entries.root_consola_proxmox_web' | transloco" autocomplete="off" data-field="name" />
        @if (!assetId()) {
          <span class="label">{{ 'vault.entries.asset' | transloco }}</span>
          @if (form.asset; as a) {
            <div class="asset">
              <span>{{ a.name }}</span>
              <p-button icon="bi bi-x-lg" size="small" severity="secondary" [text]="true"
                [ariaLabel]="'vault.entries.quitar_el_asset_credencial' | transloco" (onClick)="form.asset = null" />
            </div>
          } @else {
            <app-asset-picker inputId="vault-asset" [types]="assetTypes"
              [placeholder]="'vault.entries.opcional_busca_el_servidor' | transloco" (picked)="pickAsset($event)" />
          }
        }
        <label for="vault-user">{{ 'vault.entries.usuario' | transloco }}</label>
        <input pInputText id="vault-user" [(ngModel)]="form.username" [maxlength]="limits.username"
          [placeholder]="'vault.entries.root_root_pam_admin' | transloco" autocomplete="off" data-field="username" />
        <label for="vault-url">URL</label>
        <input pInputText id="vault-url" [(ngModel)]="form.url" [maxlength]="limits.url"
          placeholder="https://pve1:8006" autocomplete="off" data-field="url" />
        <label for="vault-notes">{{ 'vault.entries.notas' | transloco }}</label>
        <textarea pTextarea id="vault-notes" [(ngModel)]="form.notes" [maxlength]="limits.notes" rows="3"
          [placeholder]="'vault.entries.como_se_llega_a' | transloco" data-field="notes"></textarea>
        <label for="vault-rotation">{{ 'vault.entries.plazo_de_rotacion_dias' | transloco }}</label>
        <p-inputnumber inputId="vault-rotation" [(ngModel)]="form.rotationDays" [min]="limits.rotationMin"
          [max]="limits.rotationMax" [placeholder]="('vault.entries.por_defecto_ajustes' | transloco)" data-field="rotation" />
        @if (!editing()) {
          <app-vault-secret-field inputId="vault-secret" [(value)]="form.secret" [kind]="form.kind"
            [username]="form.username" [roles]="form.asset?.roles ?? assetRoles()" />
          @if (form.secret) {
            <span class="check">
              <p-checkbox inputId="vault-fresh" [(ngModel)]="form.freshSecret" [binary]="true" />
              <label for="vault-fresh">{{ 'vault.entries.es_nueva_ya_la' | transloco }}</label>
            </span>
          }
        }
      </div>
      @if (formError(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle" styleClass="mt">{{ message }}</p-message>
      }
      <ng-template #footer>
        <p-button [label]="'vault.entries.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="formOpen.set(false)" />
        <p-button [label]="'vault.entries.guardar' | transloco" icon="bi bi-check-lg" [loading]="busy()" (onClick)="save()" data-action="save-entry" />
      </ng-template>
    </p-dialog>

    <!-- Sustituir el secreto -->
    <p-dialog [header]="'vault.entries.sustituir_el_secreto' | transloco" [visible]="!!replacing()" (visibleChange)="!$event && replacing.set(null)"
      [modal]="true" [style]="{ width: 'min(34rem, 95vw)' }" data-dialog="replace-secret">
      @if (replacing(); as e) {
        <p class="text-muted">
          <strong>{{ e.name }}</strong>{{ 'vault.entries.se_guarda_como_version' | transloco }}
        </p>
        <app-vault-secret-field inputId="vault-new-secret" [label]="'vault.entries.contrasena_nueva' | transloco" [(value)]="newSecret"
          [kind]="e.kind" [username]="e.username" [roles]="e.asset?.roles ?? assetRoles()" />
        <span class="check">
          <p-checkbox inputId="vault-rotated" [(ngModel)]="rotated" [binary]="true" />
          <label for="vault-rotated">{{ 'vault.entries.ya_la_he_aplicado' | transloco }}</label>
        </span>
      }
      @if (formError(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle" styleClass="mt">{{ message }}</p-message>
      }
      <ng-template #footer>
        <p-button [label]="'vault.entries.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="replacing.set(null)" />
        <p-button [label]="'vault.entries.guardar_version' | transloco" icon="bi bi-check-lg" [loading]="busy()" (onClick)="replace()"
          data-action="save-secret" />
      </ng-template>
    </p-dialog>

    <!-- Historial de versiones -->
    <p-dialog [header]="'vault.entries.historial_de_versiones' | transloco" [visible]="!!history()" (visibleChange)="!$event && history.set(null)"
      [modal]="true" [style]="{ width: 'min(40rem, 95vw)' }" data-dialog="versions">
      @if (history(); as h) {
        <p class="text-muted"><strong>{{ h.entry.name }}</strong>{{ 'vault.entries.quien_y_cuando_nunca' | transloco }}</p>
        <div class="table-scroll">
          <p-table [value]="h.versions" size="small">
            <ng-template #header>
              <tr><th>{{ 'vault.entries.version' | transloco }}</th><th>{{ 'vault.entries.origen' | transloco }}</th><th>{{ 'vault.entries.fecha' | transloco }}</th><th>{{ 'vault.entries.por' | transloco }}</th><th></th></tr>
            </ng-template>
            <ng-template #body let-v>
              <tr [attr.data-version]="v.version">
                <td>v{{ v.version }} @if (v.current) { <p-tag [value]="'vault.entries.current' | transloco" severity="success" /> }</td>
                <td>{{ originLabel(v) }}</td>
                <td class="nowrap">{{ v.createdAt | date: 'short' }}</td>
                <td class="user">{{ v.createdBy ?? '—' }}</td>
                <td class="row-actions">
                  @if (!v.current && canReveal) {
                    <p-button [label]="'vault.entries.restaurar' | transloco" size="small" [text]="true" [disabled]="!v.available"
                      [pTooltip]="v.available ? ('vault.entries.copia_esta_version_como' | transloco) : ('vault.entries.el_almacen_ya_no' | transloco)"
                      (onClick)="restoreVersion(h.entry, v.version)" data-action="restore-version" />
                  }
                </td>
              </tr>
            </ng-template>
          </p-table>
        </div>
      }
    </p-dialog>

    <app-vault-reveal-dialog [entry]="revealing()" (closed)="revealing.set(null)" />
  `,
  styles: `
    :host {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 0.75rem;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }
    .grow {
      flex: 1;
    }
    .search {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      flex: 1 1 16rem;
      max-width: 28rem;
    }
    .search input {
      flex: 1;
      min-width: 0;
    }
    .name {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      font-weight: 600;
      min-width: 8rem;
      overflow-wrap: break-word;
    }
    .user,
    .url {
      overflow-wrap: break-word;
    }
    .user code {
      white-space: nowrap;
    }
    .url {
      max-width: 16rem;
    }
    .nowrap {
      white-space: nowrap;
    }
    .row-actions {
      white-space: nowrap;
      text-align: right;
    }
    .form {
      display: grid;
      gap: 0.4rem;
    }
    .form > label,
    .label {
      font-weight: 600;
      margin-top: 0.4rem;
    }
    .asset {
      display: flex;
      align-items: center;
      gap: 0.25rem;
    }
    .check {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      margin-top: 0.5rem;
    }
    :host ::ng-deep .form .p-select,
    :host ::ng-deep .form .p-inputnumber {
      width: 100%;
    }
    :host ::ng-deep .mt {
      margin-top: 0.75rem;
    }
    :host ::ng-deep .mb {
      margin-bottom: 0.25rem;
    }
    @media (max-width: 640px) {
      .hide-sm {
        display: none;
      }
    }
  `,
})
export class VaultEntries {
  protected readonly api = inject(VaultApi);
  private readonly messages = inject(MessageService);
  private readonly confirm = inject(ConfirmationService);
  private readonly auth = inject(AuthService);

  /** Solo las de este asset (pestaña de la ficha). */
  readonly assetId = input<string | null>(null);
  readonly assetName = input<string | null>(null);
  /** Roles del asset (para el comando de rotación). */
  readonly assetRoles = input<readonly string[]>([]);

  protected readonly kindLabels: Readonly<Record<string, string>> = VAULT_ENTRY_KIND_LABELS;
  protected readonly kindIcons: Readonly<Record<string, string>> = VAULT_KIND_ICONS;
  protected readonly kindOptions = VAULT_ENTRY_KINDS.map((value) => ({
    value,
    label: VAULT_ENTRY_KIND_LABELS[value],
  }));
  protected readonly assetTypes = ASSET_TYPES;
  protected readonly limits = {
    name: VAULT_NAME_MAX,
    username: VAULT_USERNAME_MAX,
    url: VAULT_URL_MAX,
    notes: VAULT_NOTES_MAX,
    rotationMin: VAULT_ROTATION_DAYS_MIN,
    rotationMax: VAULT_ROTATION_DAYS_MAX,
  };
  protected readonly canReveal = this.auth.can('vault.admin');

  protected readonly query = signal('');
  protected readonly trash = signal(false);
  protected readonly entries = signal<VaultEntry[]>([]);
  protected readonly overdue = signal(0);
  protected readonly loading = signal(true);
  protected readonly error = signal<string | null>(null);

  protected readonly formOpen = signal(false);
  protected readonly editing = signal<VaultEntry | null>(null);
  protected readonly formError = signal<string | null>(null);
  protected readonly busy = signal(false);
  protected form: EntryForm = emptyForm(null);

  protected readonly replacing = signal<VaultEntry | null>(null);
  protected newSecret = '';
  protected rotated = true;

  protected readonly history = signal<{ entry: VaultEntry; versions: VaultVersion[] } | null>(null);
  protected readonly revealing = signal<VaultEntry | null>(null);

  private readonly menuEntry = signal<VaultEntry | null>(null);
  protected readonly menuItems = computed<MenuItem[]>(() => {
    const e = this.menuEntry();
    if (!e) return [];
    return [
      { label: translate('vault.entries.editar'), icon: 'bi bi-pencil', command: () => this.openEdit(e) },
      {
        label: e.hasSecret ? translate('vault.entries.sustituir_el_secreto') : translate('vault.entries.guardar_el_secreto'),
        icon: 'bi bi-arrow-repeat',
        command: () => this.openReplace(e),
      },
      {
        label: translate('vault.entries.marcar_como_rotada_hoy'),
        icon: 'bi bi-check2-circle',
        command: () => this.run(this.api.markRotated(e.id), translate('vault.entries.marcada_como_rotada')),
      },
      { label: translate('vault.entries.historial_de_versiones'), icon: 'bi bi-clock-history', command: () => this.openHistory(e) },
      { separator: true },
      { label: translate('vault.entries.borrar'), icon: 'bi bi-trash3', command: () => this.confirmDelete(e) },
    ];
  });

  constructor() {
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Recarga al cambiar el asset, la papelera o la búsqueda (con un respiro al teclear).
    effect(() => {
      this.assetId();
      this.trash();
      this.query();
      clearTimeout(timer);
      timer = setTimeout(() => untracked(() => this.load()), 200);
    });
  }

  load(): void {
    this.loading.set(true);
    this.api
      .list({ assetId: this.assetId() ?? undefined, deleted: this.trash(), q: this.query() })
      .subscribe({
        next: (list) => {
          this.entries.set(list.items);
          this.overdue.set(list.overdue);
          this.loading.set(false);
          this.error.set(null);
        },
        error: (err: unknown) => {
          this.loading.set(false);
          this.error.set(apiErrorMessage(err, translate('vault.entries.no_se_pudo_cargar')));
        },
      });
  }

  protected days(iso: string | null): number {
    return Math.max(0, daysFrom(iso));
  }

  /** Solo http(s): una URL guardada con otro esquema (javascript:…) no se enlaza. */
  protected safeUrl(url: string): string | null {
    return /^https?:\/\//i.test(url) ? url : null;
  }

  protected originLabel(v: VaultVersion): string {
    return v.origin === 'restored' && v.restoredFrom
      ? translate('vault.entries.de_la_v', { restored: ORIGIN_LABELS.restored, restoredFrom: v.restoredFrom })
      : ORIGIN_LABELS[v.origin];
  }

  protected openMenu(menu: { toggle: (e: Event) => void }, event: Event, entry: VaultEntry): void {
    this.menuEntry.set(entry);
    menu.toggle(event);
  }

  protected pickAsset(asset: AssetSummary): void {
    this.form.asset = { id: asset.id, name: asset.name, roles: [] };
  }

  protected openCreate(): void {
    const id = this.assetId();
    this.form = emptyForm(id ? { id, name: this.assetName() ?? '', roles: [...this.assetRoles()] } : null);
    this.editing.set(null);
    this.formError.set(null);
    this.formOpen.set(true);
  }

  private openEdit(e: VaultEntry): void {
    this.form = {
      kind: e.kind,
      name: e.name,
      username: e.username ?? '',
      url: e.url ?? '',
      notes: e.notes ?? '',
      rotationDays: e.rotationDays,
      asset: e.asset ? { id: e.asset.id, name: e.asset.name, roles: e.asset.roles } : null,
      secret: '',
      freshSecret: true,
    };
    this.editing.set(e);
    this.formError.set(null);
    this.formOpen.set(true);
  }

  protected save(): void {
    const f = this.form;
    if (!f.name.trim()) {
      this.formError.set(translate('vault.entries.ponle_un_nombre_para'));
      return;
    }
    const fields = {
      kind: f.kind,
      name: f.name.trim(),
      username: f.username.trim() || null,
      url: f.url.trim() || null,
      notes: f.notes.trim() || null,
      rotationDays: f.rotationDays || null,
      assetId: f.asset?.id ?? null,
    };
    const editing = this.editing();
    const request = editing
      ? this.api.update(editing.id, fields)
      : this.api.create({
          ...fields,
          ...(f.secret ? { secret: f.secret, ...(f.freshSecret ? {} : { lastRotatedAt: null }) } : {}),
        });
    this.busy.set(true);
    request.subscribe({
      next: () => {
        this.busy.set(false);
        this.formOpen.set(false);
        // El secreto escrito no se queda en el formulario.
        this.form = emptyForm(null);
        this.messages.add({ severity: 'success', summary: editing ? translate('vault.entries.credencial_guardada') : translate('vault.entries.credencial_creada'), life: 4000 });
        this.load();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.formError.set(apiErrorMessage(err, translate('vault.entries.no_se_pudo_guardar')));
      },
    });
  }

  private openReplace(e: VaultEntry): void {
    this.newSecret = '';
    this.rotated = true;
    this.formError.set(null);
    this.replacing.set(e);
  }

  protected replace(): void {
    const e = this.replacing();
    if (!e) return;
    if (!this.newSecret) {
      this.formError.set(translate('vault.entries.escribe_o_genera_la'));
      return;
    }
    this.busy.set(true);
    this.api.replaceSecret(e.id, { secret: this.newSecret, rotated: this.rotated }).subscribe({
      next: (updated) => {
        this.busy.set(false);
        this.newSecret = '';
        this.replacing.set(null);
        this.messages.add({ severity: 'success', summary: translate('vault.entries.guardada_como_v', { currentVersion: updated.currentVersion }), life: 4000 });
        this.load();
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.formError.set(apiErrorMessage(err, translate('vault.entries.no_se_pudo_guardar_2')));
      },
    });
  }

  private openHistory(e: VaultEntry): void {
    this.api.versions(e.id).subscribe({
      next: (versions) => this.history.set({ entry: e, versions }),
      error: (err: unknown) =>
        this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vault.entries.no_se_pudo_cargar_2')), life: 6000 }),
    });
  }

  protected restoreVersion(e: VaultEntry, version: number): void {
    this.confirm.confirm({
      header: translate('vault.entries.restaurar_la_v_de', { version, name: e.name }),
      message: translate('vault.entries.se_guarda_como_una'),
      icon: 'bi bi-clock-history',
      acceptLabel: translate('vault.entries.restaurar'),
      rejectLabel: translate('vault.entries.cancelar'),
      rejectButtonProps: { severity: 'secondary', text: true },
      accept: () =>
        this.api.restoreVersion(e.id, version).subscribe({
          next: (updated) => {
            this.messages.add({ severity: 'success', summary: translate('vault.entries.restaurada_como_v', { currentVersion: updated.currentVersion }), life: 4000 });
            this.history.set(null);
            this.load();
          },
          error: (err: unknown) =>
            this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vault.entries.no_se_pudo_restaurar')), life: 6000 }),
        }),
    });
  }

  private confirmDelete(e: VaultEntry): void {
    this.confirm.confirm({
      header: translate('vault.entries.borrar_2', { name: e.name }),
      message: translate('vault.entries.va_a_la_papelera'),
      icon: 'bi bi-trash3',
      acceptLabel: translate('vault.entries.borrar'),
      rejectLabel: translate('vault.entries.cancelar'),
      acceptButtonProps: { severity: 'danger' },
      rejectButtonProps: { severity: 'secondary', text: true },
      accept: () => this.run(this.api.remove(e.id), translate('vault.entries.credencial_en_la_papelera')),
    });
  }

  protected restore(id: string): void {
    this.run(this.api.restore(id), translate('vault.entries.credencial_recuperada'));
  }

  protected run(request: Observable<unknown>, summary: string): void {
    request.subscribe({
      next: () => {
        this.messages.add({ severity: 'success', summary, life: 4000 });
        this.load();
      },
      error: (err: unknown) =>
        this.messages.add({ severity: 'error', summary: apiErrorMessage(err, translate('vault.entries.no_se_pudo_completar')), life: 6000 }),
    });
  }
}

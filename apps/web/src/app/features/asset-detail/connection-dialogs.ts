import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import type { Asset } from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { InputTextModule } from '@openng/optimus-ui/inputtext';
import { MessageModule } from '@openng/optimus-ui/message';
import { firstValueFrom } from 'rxjs';
import { ConnectionApi } from '../../core/api/connection-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';

/** Mismas reglas que el alta (`HOST` en la API): hostname o IPv4, o IPv6 sin corchetes. */
const HOST = /^(?!-)[A-Za-z0-9.-]{1,253}$|^[0-9A-Fa-f:]{2,39}$/;

const SOURCE_LABELS = { proxmox: 'Proxmox', get dns() {
    return translate('assetDetail.connectionDialogs.un_registro_dns');
  } } as const;

/** Se puede tocar la conexión: servidor con SSH propio, no retirado ni duplicado. */
function changeable(a: Asset): boolean {
  return !!a.connection && a.status !== 'retired' && !a.duplicateOfId;
}

function validAddress(host: string, port: number | null): boolean {
  return HOST.test(host.trim()) && port !== null && Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * «Cambiar dirección» de un servidor (issue #9): nueva IP, otro nombre DNS u otro puerto sin
 * perder el historial. El worker comprueba antes en la dirección nueva que la host key es la
 * fijada; si no, no se guarda nada. También enseña la dirección anterior y la sugerida.
 */
@Component({
  selector: 'app-connection-change',
  imports: [TranslocoPipe, DatePipe, FormsModule, ButtonModule, DialogModule, InputTextModule, MessageModule],
  template: `
    @let a = asset();
    @if (a.previousConnection; as prev) {
      <small class="muted d-block" data-previous-connection>
        {{ 'assetDetail.connectionDialogs.antes' | transloco }} <code>{{ prev.host }}:{{ prev.port }}</code>
      </small>
    }
    @if (canChange()) {
      <p-button
        [label]="'assetDetail.connectionDialogs.cambiar_direccion' | transloco"
        icon="bi bi-signpost-split"
        size="small"
        [text]="true"
        severity="secondary"
        data-action="change-connection"
        (onClick)="open()"
      />
    }
    @if (a.connectionSuggestion; as s) {
      <p-message severity="warn" icon="bi bi-signpost-split" styleClass="suggestion" data-warning="connection-suggestion">
        <span>
          {{ 'assetDetail.connectionDialogs.no_responde_en' | transloco }} <code>{{ a.connection?.host }}</code>{{ 'assetDetail.connectionDialogs.segun' | transloco: { source: sourceLabel(s.source) } }}
          @if (s.sourceAssetName) {
            ({{ s.sourceAssetName }})
          }
          {{ 'assetDetail.connectionDialogs.ahora_esta_en' | transloco }} <code>{{ s.host }}</code>
          <small class="muted">· {{ s.suggestedAt | date: 'short' }}</small>
        </span>
        @if (canChange()) {
          <p-button [label]="'assetDetail.connectionDialogs.usar_esta_direccion' | transloco" size="small" [text]="true" data-action="use-suggestion" (onClick)="open(s.host)" />
        }
      </p-message>
    }

    <p-dialog
      [header]="'assetDetail.connectionDialogs.cambiar_la_direccion_de' | transloco: { name: a.name }"
      [visible]="visible()"
      (visibleChange)="visible.set($event)"
      [modal]="true"
      [style]="{ width: 'min(32rem, 95vw)' }"
      data-dialog="change-connection"
    >
      <p class="muted">
        {{ 'assetDetail.connectionDialogs.se_conserva_todo_su' | transloco }}
      </p>
      <div class="fields">
        <label for="connHost">{{ 'assetDetail.connectionDialogs.ip_o_nombre_dns' | transloco }}</label>
        <input pInputText id="connHost" autocomplete="off" [ngModel]="host()" (ngModelChange)="host.set($event)" />
        <label for="connPort">{{ 'assetDetail.connectionDialogs.puerto_ssh' | transloco }}</label>
        <input pInputText id="connPort" type="number" min="1" max="65535" [ngModel]="port()" (ngModelChange)="port.set($event)" />
      </div>
      @if (busy()) {
        <p-message severity="info" icon="bi bi-hourglass-split" data-connection-checking>
          {{ 'assetDetail.connectionDialogs.comprobando_la_host_key' | transloco }}
        </p-message>
      }
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-shield-exclamation" data-connection-error>{{ message }}</p-message>
      }
      <ng-template #footer>
        <p-button [label]="'assetDetail.connectionDialogs.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="visible.set(false)" />
        <p-button
          [label]="'assetDetail.connectionDialogs.comprobar_y_guardar' | transloco"
          icon="bi bi-check2"
          [disabled]="!canSave()"
          [loading]="busy()"
          data-action="save-connection"
          (onClick)="save()"
        />
      </ng-template>
    </p-dialog>
  `,
  styles: `
    .muted {
      color: var(--p-text-muted-color);
    }
    .d-block {
      display: block;
    }
    .fields {
      display: grid;
      gap: 0.35rem;
      margin-bottom: 0.75rem;
    }
    :host ::ng-deep .suggestion {
      margin-top: 0.5rem;
    }
  `,
})
export class ConnectionChange {
  private readonly api = inject(ConnectionApi);
  private readonly messages = inject(MessageService);
  private readonly auth = inject(AuthService);

  readonly asset = input.required<Asset>();
  /** La dirección cambió (la ficha se recarga). */
  readonly changed = output<void>();

  protected readonly visible = signal(false);
  protected readonly host = signal('');
  protected readonly port = signal<number | null>(22);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);

  protected readonly canChange = computed(
    () => this.auth.can('assets.write') && changeable(this.asset()),
  );

  protected readonly canSave = computed(() => {
    const c = this.asset().connection;
    const host = this.host().trim();
    const port = Number(this.port());
    if (this.busy() || !validAddress(host, port)) return false;
    return !c || host !== c.host || port !== c.port;
  });

  protected sourceLabel(source: keyof typeof SOURCE_LABELS): string {
    return SOURCE_LABELS[source];
  }

  open(host?: string): void {
    const c = this.asset().connection;
    this.host.set(host ?? c?.host ?? '');
    this.port.set(c?.port ?? 22);
    this.error.set(null);
    this.visible.set(true);
  }

  protected async save(): Promise<void> {
    if (!this.canSave()) return;
    this.busy.set(true);
    this.error.set(null);
    try {
      const result = await firstValueFrom(
        this.api.change(this.asset().id, { host: this.host().trim(), port: Number(this.port()) }),
      );
      this.visible.set(false);
      this.messages.add({
        severity: 'success',
        summary: translate('assetDetail.connectionDialogs.direccion_cambiada'),
        detail: translate('assetDetail.connectionDialogs.host_key_comprobada', { hostKeyFingerprint: result.hostKeyFingerprint, nueva: result.collectJobId ? translate('assetDetail.connectionDialogs.recoleccion_encolada_en_la') : '' }).trim(),
      });
      this.changed.emit();
    } catch (err) {
      this.error.set(apiErrorMessage(err, translate('assetDetail.connectionDialogs.no_se_pudo_cambiar')));
    } finally {
      this.busy.set(false);
    }
  }
}

/**
 * «Mover la conexión al original y retirar este», en el aviso de duplicado (issue #9): el
 * original se queda con la conexión y el acceso de este (los del último alta) y este se retira.
 * Si sus host keys fijadas son distintas (servidor reinstalado y dado de alta otra vez), el
 * original adopta la de este, que leyó el script en el propio servidor: solo un admin y
 * escribiendo el nombre del original.
 */
@Component({
  selector: 'app-duplicate-merge',
  imports: [TranslocoPipe, FormsModule, ButtonModule, DialogModule, InputTextModule, MessageModule],
  template: `
    @let a = asset();
    @let o = original();
    @if (canMerge()) {
      <p-button
        [label]="'assetDetail.mover_la_conexion_al' | transloco"
        icon="bi bi-sign-merge-left"
        size="small"
        [text]="true"
        data-action="merge-duplicate"
        (onClick)="open()"
      />
    }
    <p-dialog
      [header]="'assetDetail.connectionDialogs.unir_con' | transloco: { name: o.name }"
      [visible]="visible()"
      (visibleChange)="visible.set($event)"
      [modal]="true"
      [style]="{ width: 'min(36rem, 95vw)' }"
      data-dialog="merge-duplicate"
    >
      <p>
        {{ 'assetDetail.connectionDialogs.pasara_a_conectarse' | transloco: { original: o.name, duplicate: a.name, host: a.connection?.host ?? '' } }}
      </p>
      @if (hostKeyChanged()) {
        <p-message severity="warn" icon="bi bi-shield-exclamation" data-warning="merge-host-key">
          <span>
            {{ 'assetDetail.connectionDialogs.host_key_distinta' | transloco: { original: o.name } }}
            <code>{{ a.duplicateOfHostKey }}</code> → <code>{{ a.hostKeyFingerprint }}</code>.
            {{ 'assetDetail.connectionDialogs.unelos_solo_si' | transloco }}
          </span>
        </p-message>
        @if (canChangeHostKey()) {
          <label for="mergeName">{{ 'assetDetail.connectionDialogs.escribe' | transloco }} <code>{{ o.name }}</code> {{ 'assetDetail.connectionDialogs.para_confirmar' | transloco }}</label>
          <input pInputText id="mergeName" autocomplete="off" class="confirm" [ngModel]="confirmName()" (ngModelChange)="confirmName.set($event)" />
        } @else {
          <p-message severity="info" icon="bi bi-person-lock" data-merge-admin-only>
            {{ 'assetDetail.connectionDialogs.solo_un_administrador' | transloco }}
          </p-message>
        }
      }
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle" data-merge-error>{{ message }}</p-message>
      }
      <ng-template #footer>
        <p-button [label]="'assetDetail.connectionDialogs.cancelar' | transloco" severity="secondary" [text]="true" (onClick)="visible.set(false)" />
        <p-button
          [label]="'assetDetail.unir_y_retirar_este' | transloco"
          icon="bi bi-sign-merge-left"
          [severity]="hostKeyChanged() ? 'danger' : undefined"
          [disabled]="!canSave()"
          [loading]="busy()"
          data-action="confirm-merge-duplicate"
          (onClick)="save()"
        />
      </ng-template>
    </p-dialog>
  `,
  styles: `
    .confirm {
      width: 100%;
      margin: 0.35rem 0 0.5rem;
    }
    :host ::ng-deep p-message {
      display: block;
      margin-bottom: 0.75rem;
    }
  `,
})
export class DuplicateMerge {
  private readonly api = inject(ConnectionApi);
  private readonly messages = inject(MessageService);
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);

  /** El duplicado (el asset de la ficha). */
  readonly asset = input.required<Asset>();
  readonly original = input.required<{ id: string; name: string }>();

  protected readonly visible = signal(false);
  protected readonly confirmName = signal('');
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);

  protected readonly canMerge = computed(
    () => this.auth.can('assets.write') && this.asset().status !== 'retired',
  );
  protected readonly hostKeyChanged = computed(() => {
    const a = this.asset();
    return !!a.duplicateOfHostKey && !!a.hostKeyFingerprint && a.duplicateOfHostKey !== a.hostKeyFingerprint;
  });
  protected readonly canChangeHostKey = computed(() => this.auth.can('assets.host_key'));
  protected readonly canSave = computed(() => {
    if (this.busy()) return false;
    if (!this.hostKeyChanged()) return true;
    return this.canChangeHostKey() && this.confirmName().trim() === this.original().name;
  });

  open(): void {
    this.confirmName.set('');
    this.error.set(null);
    this.visible.set(true);
  }

  protected async save(): Promise<void> {
    if (!this.canSave()) return;
    this.busy.set(true);
    this.error.set(null);
    try {
      const result = await firstValueFrom(
        this.api.mergeIntoOriginal(
          this.asset().id,
          this.hostKeyChanged() ? { confirmName: this.confirmName().trim() } : {},
        ),
      );
      this.visible.set(false);
      this.messages.add({
        severity: 'success',
        summary: translate('assetDetail.unido_con', { name: this.original().name }),
        detail: result.collectJobId ? translate('assetDetail.recoleccion_encolada_en_el') : undefined,
      });
      void this.router.navigate(['/assets', result.originalId]);
    } catch (err) {
      this.error.set(apiErrorMessage(err, translate('assetDetail.no_se_pudo_unir')));
    } finally {
      this.busy.set(false);
    }
  }
}

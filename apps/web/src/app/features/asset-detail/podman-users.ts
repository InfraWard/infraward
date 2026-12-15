import { TranslocoPipe, translate } from '@jsverse/transloco';
import { Component, computed, inject, input, signal } from '@angular/core';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import {
  PODMAN_ENABLE_MAX_USERS,
  podmanEnableCommand,
  podmanUserNeedsEnable,
  podmanUserState,
  type Asset,
  type AssetTerminalStatus,
  type PodmanRootlessUser,
  type PodmanUserState,
} from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { DialogModule } from '@openng/optimus-ui/dialog';
import { TagModule } from '@openng/optimus-ui/tag';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import { catchError, of, switchMap } from 'rxjs';
import { TerminalApi } from '../../core/api/terminal-api';
import type { TagSeverity } from '../../shared/labels';

export const PODMAN_USER_STATE_LABELS: Record<PodmanUserState, string> = {
  get inventoried() {
    return translate('assetDetail.podmanUsers.inventariado');
  },
  get no_socket() {
    return translate('assetDetail.podmanUsers.sin_socket');
  },
  get not_enabled() {
    return translate('assetDetail.podmanUsers.sin_habilitar');
  },
};

const STATE_SEVERITY: Record<PodmanUserState, TagSeverity> = {
  inventoried: 'success',
  no_socket: 'warn',
  not_enabled: 'secondary',
};

/** Usuarios de Podman rootless detectados en la última recolección (`facts.detected.podmanUsers`). */
export function detectedPodmanUsers(asset: Asset): PodmanRootlessUser[] {
  const detected = (asset.facts as { detected?: { podmanUsers?: unknown } } | null)?.detected;
  return Array.isArray(detected?.podmanUsers) ? (detected.podmanUsers as PodmanRootlessUser[]) : [];
}

/** URL de la terminal de solo lectura que ejecuta «Habilitar» con el acceso de administración. */
export function podmanEnableTerminalUrl(assetId: string, users: readonly string[]): string {
  const query = new URLSearchParams({ action: 'podman-enable', users: users.join(',') });
  return `/assets/${encodeURIComponent(assetId)}/terminal?${query}`;
}

/**
 * «Usuarios de Podman» (DESIGN §8): los usuarios con Podman rootless que la recolección detecta
 * sola (contenedores en marcha, socket o almacenamiento en su home) y si se inventarían. Los que
 * faltan se habilitan con un comando para copiar o, si el servidor tiene el acceso de
 * administración y la persona puede abrir terminal, ejecutándolo en una terminal de solo lectura.
 */
@Component({
  selector: 'app-podman-users',
  imports: [TranslocoPipe, ButtonModule, CardModule, DialogModule, TagModule, TooltipModule],
  template: `
    <p-card styleClass="card" data-section="podman-users">
      <ng-template #title>
        <i class="bi bi-people" aria-hidden="true"></i> {{ 'assetDetail.podmanUsers.usuarios_de_podman' | transloco }}
      </ng-template>
      <ul class="list">
        @for (u of users(); track u.uid) {
          <li [attr.data-podman-user]="u.name ?? u.uid">
            <strong>{{ u.name ?? 'uid ' + u.uid }}</strong>
            <small class="muted">{{ 'assetDetail.podmanUsers.uid' | transloco: { uid: u.uid } }}</small>
            <p-tag
              [value]="stateLabels[state(u)]"
              [severity]="stateSeverity[state(u)]"
              [attr.data-podman-state]="state(u)"
            />
            @if (u.containers) {
              <small>{{ 'assetDetail.podmanUsers.en_marcha' | transloco: { containers: u.containers, contenedores: (u.containers === 1 ? ('assetDetail.podmanUsers.contenedor' | transloco) : ('assetDetail.podmanUsers.contenedores' | transloco)) } }}</small>
            }
            @if (state(u) !== 'inventoried' && !u.linger) {
              <small class="muted" [pTooltip]="'assetDetail.podmanUsers.sin_linger_su_socket' | transloco">{{ 'assetDetail.podmanUsers.sin_linger' | transloco }}</small>
            }
          </li>
        }
      </ul>
      @if (pending().length) {
        <p class="muted">
          {{ 'assetDetail.podmanUsers.sus_contenedores_no_se' | transloco }}
        </p>
        <p-button
          [label]="pending().length === 1 ? ('assetDetail.podmanUsers.habilitar' | transloco) + pending()[0] : ('assetDetail.podmanUsers.habilitar_2' | transloco) + pending().length + ')'"
          icon="bi bi-unlock"
          size="small"
          [outlined]="true"
          data-action="podman-enable"
          (onClick)="open.set(true)"
        />
      }
    </p-card>

    <p-dialog
      [header]="'assetDetail.podmanUsers.habilitar_podman_rootless' | transloco"
      [visible]="open()"
      (visibleChange)="open.set($event)"
      [modal]="true"
      [style]="{ width: 'min(48rem, 95vw)' }"
      data-dialog="podman-enable"
    >
      <p>
        {{ 'assetDetail.podmanUsers.para' | transloco }} <strong>{{ pending().join(', ') }}</strong>{{ 'assetDetail.podmanUsers.activa_linger_el_socket' | transloco }}<code>systemctl --user enable --now podman.socket</code>{{ 'assetDetail.podmanUsers.y_los_anade_a' | transloco }}
        <code>/etc/infraward/podman-users</code>{{ 'assetDetail.podmanUsers.ejecutalo_en_el_servidor' | transloco }}
      </p>
      <div class="command">
        <pre data-podman-command><code>{{ command() }}</code></pre>
        <p-button icon="bi bi-clipboard" [text]="true" severity="secondary" [ariaLabel]="'assetDetail.podmanUsers.copiar_el_comando' | transloco" data-action="podman-copy" (onClick)="copy()" />
      </div>
      @if (terminal(); as t) {
        @if (t.allowed) {
          <p class="muted">
            {{ 'assetDetail.podmanUsers.o_ejecutalo_desde_aqui' | transloco }} <code>{{ t.account }}</code>{{ 'assetDetail.podmanUsers.se_abre_una_terminal' | transloco }}
            <strong>{{ 'assetDetail.podmanUsers.solo_lectura' | transloco }}</strong> {{ 'assetDetail.podmanUsers.en_otra_pestana_donde' | transloco }}
          </p>
        }
      }
      <p class="muted">{{ 'assetDetail.podmanUsers.despues_vuelve_a_recolectar' | transloco }}</p>
      <ng-template #footer>
        <p-button [label]="'assetDetail.podmanUsers.cerrar' | transloco" severity="secondary" [text]="true" (onClick)="open.set(false)" />
        @if (terminal(); as t) {
          @if (t.allowed) {
            <span [pTooltip]="t.available ? undefined : (t.reason ?? undefined)">
              <p-button
                [label]="('assetDetail.podmanUsers.ejecutar_con' | transloco) + t.account"
                icon="bi bi-terminal"
                [disabled]="!t.available"
                data-action="podman-run"
                (onClick)="run()"
              />
            </span>
          }
        }
      </ng-template>
    </p-dialog>
  `,
  styles: `
    .list {
      list-style: none;
      margin: 0 0 0.5rem;
      padding: 0;
      display: grid;
      gap: 0.25rem;
    }
    li {
      display: flex;
      align-items: center;
      gap: 0.4rem;
      flex-wrap: wrap;
    }
    .muted {
      color: var(--p-text-muted-color);
    }
    .command {
      display: flex;
      align-items: flex-start;
      gap: 0.25rem;
    }
    pre {
      flex: 1;
      min-width: 0;
      max-height: 16rem;
      overflow: auto;
      margin: 0;
      padding: 0.5rem;
      font-size: 0.8rem;
      background: var(--p-content-hover-background);
      border-radius: var(--p-content-border-radius);
    }
  `,
})
export class PodmanUsersCard {
  readonly asset = input.required<Asset>();
  private readonly api = inject(TerminalApi);
  private readonly messages = inject(MessageService);

  protected readonly stateLabels = PODMAN_USER_STATE_LABELS;
  protected readonly stateSeverity = STATE_SEVERITY;
  protected readonly open = signal(false);

  readonly users = computed(() => detectedPodmanUsers(this.asset()));
  /** Los que se pueden habilitar (con nombre y sin inventariar), hasta el máximo de una vez. */
  readonly pending = computed(() =>
    this.users()
      .filter(podmanUserNeedsEnable)
      .map((u) => u.name!)
      .slice(0, PODMAN_ENABLE_MAX_USERS),
  );
  readonly command = computed(() =>
    this.pending().length ? podmanEnableCommand(this.pending()) : '',
  );

  /** ¿Puede esta persona abrir terminal aquí? (la opción «Ejecutar con …»). */
  readonly terminal = toSignal(
    toObservable(computed(() => this.asset().id)).pipe(
      switchMap((id) =>
        this.api.status(id).pipe(catchError(() => of<AssetTerminalStatus | null>(null))),
      ),
    ),
    { initialValue: null },
  );

  protected state(user: PodmanRootlessUser): PodmanUserState {
    return podmanUserState(user);
  }

  async copy(): Promise<void> {
    try {
      await navigator.clipboard.writeText(this.command());
      this.messages.add({ severity: 'success', summary: translate('assetDetail.podmanUsers.comando_copiado') });
    } catch {
      // Sin permiso de portapapeles: el comando sigue a la vista para copiarlo a mano.
    }
  }

  /** En otra pestaña, sin `opener` (como «Abrir terminal»). */
  run(): void {
    window.open(podmanEnableTerminalUrl(this.asset().id, this.pending()), '_blank', 'noopener');
    this.open.set(false);
  }
}

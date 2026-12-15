import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, inject, input, signal } from '@angular/core';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import type { AuthEventKind, AuthEventPage, AuthOverview } from '@infraward/shared-types';
import { CardModule } from '@openng/optimus-ui/card';
import { SelectModule } from '@openng/optimus-ui/select';
import { TagModule } from '@openng/optimus-ui/tag';
import { catchError, combineLatest, of, switchMap } from 'rxjs';
import { AuthEventsApi } from '../../core/api/auth-events-api';

const KIND_LABELS: Record<AuthEventKind, string> = {
  get ssh_ok() {
    return translate('assetDetail.accessLog.ssh_correcto');
  },
  get ssh_fail() {
    return translate('assetDetail.accessLog.ssh_fallido');
  },
  get ssh_invalid_user() {
    return translate('assetDetail.accessLog.ssh_con_usuario_inexistente');
  },
  sudo_ok: 'sudo',
  get sudo_fail() {
    return translate('assetDetail.accessLog.sudo_fallido');
  },
  su_ok: 'su',
  get su_fail() {
    return translate('assetDetail.accessLog.su_fallido');
  },
};

const KIND_TAG: Record<AuthEventKind, 'success' | 'danger' | 'warn' | 'info'> = {
  ssh_ok: 'success',
  ssh_fail: 'warn',
  ssh_invalid_user: 'warn',
  sudo_ok: 'info',
  sudo_fail: 'danger',
  su_ok: 'info',
  su_fail: 'danger',
};

/**
 * Pestaña «Accesos» (issue #11): lo que el ayudante de root leyó del log de autenticación del
 * servidor (logins SSH, sudo y su), las redes desde las que se entra y las huellas de
 * `authorized_keys`. Solo con `assets.operate` (usuarios e IPs son datos personales).
 */
@Component({
  selector: 'app-asset-access-log',
  imports: [TranslocoPipe, DatePipe, FormsModule, CardModule, SelectModule, TagModule],
  template: `
    @if (overview(); as o) {
      @if (!o.readAt) {
        <p class="muted" data-access-empty>
          {{ 'assetDetail.accessLog.aun_no_se_ha' | transloco }}
        </p>
      } @else {
        <p class="muted">{{ 'assetDetail.accessLog.leido_hasta_la_primera' | transloco: { readAt: (o.readAt | date: 'medium') } }}</p>
      }
      <div class="grid2">
        <p-card styleClass="card" data-section="access-sources">
          <ng-template #title><i class="bi bi-globe2" aria-hidden="true"></i> {{ 'assetDetail.accessLog.redes_desde_las_que' | transloco }}</ng-template>
          @for (s of o.sources; track s.network) {
            <div class="row">
              <code>{{ s.network }}</code>
              <span>{{ s.users.join(', ') }}</span>
              <small class="muted">{{ s.firstSeen | date: 'short' }} – {{ s.lastSeen | date: 'short' }}</small>
            </div>
          } @empty {
            <span class="muted">{{ 'assetDetail.accessLog.ninguna_todavia' | transloco }}</span>
          }
        </p-card>
        <p-card styleClass="card" data-section="access-keys">
          <ng-template #title><i class="bi bi-key" aria-hidden="true"></i> {{ 'assetDetail.accessLog.claves_en_authorized_keys' | transloco }}</ng-template>
          @for (k of o.keys; track k.user + k.fingerprint) {
            <div class="row">
              <strong>{{ k.user }}</strong>
              <code>{{ k.fingerprint }}</code>
              <small class="muted">{{ 'assetDetail.accessLog.desde' | transloco: { firstSeen: (k.firstSeen | date: 'short') } }}</small>
            </div>
          } @empty {
            <span class="muted">{{ 'assetDetail.accessLog.ninguna_leida' | transloco }}</span>
          }
        </p-card>
      </div>
    }
    <p-card styleClass="card" data-section="access-events">
      <ng-template #title><i class="bi bi-person-lock" aria-hidden="true"></i> {{ 'assetDetail.accessLog.accesos' | transloco }}</ng-template>
      <p-select
        [options]="kinds"
        optionLabel="label"
        optionValue="value"
        [ngModel]="kind()"
        (ngModelChange)="kind.set($event)"
        [placeholder]="'assetDetail.accessLog.todos' | transloco"
        [showClear]="true"
        [ariaLabel]="'assetDetail.accessLog.tipo_de_acceso' | transloco"
        size="small"
      />
      @if (events(); as page) {
        <table class="data-table" data-access-events>
          <thead>
            <tr><th>{{ 'assetDetail.accessLog.cuando' | transloco }}</th><th>{{ 'assetDetail.accessLog.tipo' | transloco }}</th><th>{{ 'assetDetail.accessLog.usuario' | transloco }}</th><th>{{ 'assetDetail.accessLog.origen' | transloco }}</th><th>{{ 'assetDetail.accessLog.metodo' | transloco }}</th></tr>
          </thead>
          <tbody>
            @for (e of page.items; track e.id) {
              <tr>
                <td>{{ e.at | date: 'medium' }}</td>
                <td><p-tag [value]="kindLabel(e.kind)" [severity]="kindTag(e.kind)" /></td>
                <td>{{ e.user ?? '—' }}</td>
                <td><code>{{ e.sourceIp ?? '—' }}</code></td>
                <td>{{ e.method ?? '—' }}</td>
              </tr>
            } @empty {
              <tr><td colspan="5" class="muted">{{ 'assetDetail.accessLog.sin_accesos_registrados' | transloco }}</td></tr>
            }
          </tbody>
        </table>
        @if (page.total > page.items.length) {
          <small class="muted">{{ 'assetDetail.accessLog.los_mas_recientes_de' | transloco: { items: page.items.length, total: page.total } }}</small>
        }
      }
    </p-card>
  `,
  styles: `
    :host {
      display: grid;
      gap: 1rem;
    }
    .muted {
      color: var(--p-text-muted-color);
    }
    .grid2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(20rem, 1fr));
      gap: 1rem;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: baseline;
      padding: 0.25rem 0;
    }
    .data-table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 0.5rem;
    }
    .data-table th,
    .data-table td {
      text-align: left;
      padding: 0.35rem 0.5rem;
      border-bottom: 1px solid var(--p-content-border-color);
    }
  `,
})
export class AssetAccessLog {
  private readonly api = inject(AuthEventsApi);

  readonly assetId = input.required<string>();
  protected readonly kind = signal<AuthEventKind | null>(null);
  protected readonly kinds = (Object.keys(KIND_LABELS) as AuthEventKind[]).map((value) => ({
    value,
    label: KIND_LABELS[value],
  }));

  protected readonly overview = toSignal(
    toObservable(this.assetId).pipe(
      switchMap((id) => this.api.overview(id).pipe(catchError(() => of(null as AuthOverview | null)))),
    ),
    { initialValue: null },
  );

  protected readonly events = toSignal(
    combineLatest([toObservable(this.assetId), toObservable(this.kind)]).pipe(
      switchMap(([id, kind]) =>
        this.api
          .events(id, { kind: kind ?? undefined, limit: 200 })
          .pipe(catchError(() => of(null as AuthEventPage | null))),
      ),
    ),
    { initialValue: null },
  );

  protected kindLabel(k: AuthEventKind): string {
    return KIND_LABELS[k];
  }
  protected kindTag(k: AuthEventKind) {
    return KIND_TAG[k];
  }
}

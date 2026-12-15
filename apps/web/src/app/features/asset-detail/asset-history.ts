import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, computed, inject, input } from '@angular/core';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import type { AuditEvent } from '@infraward/shared-types';
import { CardModule } from '@openng/optimus-ui/card';
import { catchError, map, of, switchMap } from 'rxjs';
import { AuditApi } from '../../core/api/audit-api';
import { AuthService } from '../../core/auth/auth.service';
import { AUDIT_ACTION_LABELS, auditDetail } from '../../shared/audit-labels';

/** Eventos que caben en la tarjeta (el resto, en Ajustes › Auditoría). */
const LIMIT = 10;

/**
 * «Historial» de la ficha (issue #9): lo último que se hizo con el asset según el registro de
 * auditoría (cambios de dirección, de host key, renombrados, bajas…). Solo con `audit.read`.
 */
@Component({
  selector: 'app-asset-history',
  imports: [TranslocoPipe, DatePipe, CardModule],
  template: `
    @if (events(); as list) {
      <p-card styleClass="card" data-section="history">
        <ng-template #title><i class="bi bi-clock-history" aria-hidden="true"></i> {{ 'assetDetail.history.historial' | transloco }}</ng-template>
        @if (list.length) {
          <ul class="events">
            @for (e of list; track e.id) {
              <li [class.failed]="e.outcome !== 'success'">
                <span class="when">{{ e.occurredAt | date: 'short' }}</span>
                <strong>{{ label(e) }}</strong>
                @if (detail(e); as d) {
                  <span class="muted"> · {{ d }}</span>
                }
                @if (e.actorEmail) {
                  <small class="muted d-block">{{ e.actorEmail }}</small>
                }
              </li>
            }
          </ul>
        } @else {
          <span class="muted">{{ 'assetDetail.history.sin_eventos_registrados' | transloco }}</span>
        }
      </p-card>
    }
  `,
  styles: `
    .events {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.5rem;
    }
    .when {
      margin-right: 0.5rem;
      font-variant-numeric: tabular-nums;
    }
    .failed strong {
      color: var(--p-red-500);
    }
    .muted {
      color: var(--p-text-muted-color);
    }
    .d-block {
      display: block;
    }
  `,
})
export class AssetHistoryCard {
  private readonly audit = inject(AuditApi);
  private readonly auth = inject(AuthService);

  readonly assetId = input.required<string>();
  /** Cambia tras una acción en la ficha: vuelve a pedir el historial. */
  readonly version = input<unknown>(null);

  private readonly request = computed(() => ({ id: this.assetId(), version: this.version() }));

  /** null: sin permiso o sin cargar (no se enseña la tarjeta). */
  protected readonly events = toSignal(
    toObservable(this.request).pipe(
      switchMap(({ id }) =>
        this.auth.can('audit.read')
          ? this.audit.list({ targetId: id, limit: LIMIT }).pipe(
              map((page) => page.items as AuditEvent[]),
              catchError(() => of(null)),
            )
          : of(null),
      ),
    ),
    { initialValue: null },
  );

  protected label(e: AuditEvent): string {
    const base = AUDIT_ACTION_LABELS[e.action] ?? e.action;
    return e.outcome === 'success' ? base : translate('assetDetail.history.rechazado', { base });
  }

  protected detail(e: AuditEvent): string {
    return auditDetail(e);
  }
}

import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, effect, inject, input, signal } from '@angular/core';
import type { DnsCheckReason, DnsRecordCheck } from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { TagModule } from '@openng/optimus-ui/tag';
import { DomainsApi } from '../../core/api/domains-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';

/** Qué significa cada motivo, para la ficha. */
export const DNS_REASON_TEXT: Record<DnsCheckReason, string> = {
  get linked() {
    return translate('assetDetail.dnsCheck.apunta_a_un_asset');
  },
  get retired_target() {
    return translate('assetDetail.dnsCheck.solo_apuntan_a_esa');
  },
  get private_unknown() {
    return translate('assetDetail.dnsCheck.apunta_a_una_ip');
  },
  get public_unknown() {
    return translate('assetDetail.dnsCheck.apunta_a_una_ip_2');
  },
  get cname_internal_missing() {
    return translate('assetDetail.dnsCheck.es_un_cname_a');
  },
  get cname_internal() {
    return translate('assetDetail.dnsCheck.es_un_cname_a_2');
  },
  get cname_nxdomain() {
    return translate('assetDetail.dnsCheck.es_un_cname_a_3');
  },
  get cname_external() {
    return translate('assetDetail.dnsCheck.es_un_cname_a_4');
  },
  get cname_takeover_service() {
    return translate('assetDetail.dnsCheck.es_un_cname_a_5');
  },
  get cname_tunnel() {
    return translate('assetDetail.dnsCheck.es_un_cname_a_6');
  },
  get unchecked() {
    return translate('assetDetail.dnsCheck.no_se_pudo_comprobar');
  },
};

/**
 * Comprobación de un registro DNS A, AAAA o CNAME (DESIGN §13): si es colgante, por qué, y
 * «Marcar como esperado» (vale mientras el registro no cambie de valor) o «Reabrir».
 */
@Component({
  selector: 'app-dns-check',
  imports: [TranslocoPipe, DatePipe, ButtonModule, CardModule, TagModule],
  template: `
    @if (check(); as c) {
      <p-card styleClass="card" data-section="dns-check">
        <ng-template #title><i class="bi bi-shield-exclamation" aria-hidden="true"></i> {{ 'assetDetail.dnsCheck.comprobacion' | transloco }}</ng-template>
        <p class="usage-line">
          @if (c.accepted) {
            <p-tag [value]="'assetDetail.dnsCheck.esperado' | transloco" severity="secondary" icon="bi bi-check2-circle" data-dns-level="accepted" />
          } @else if (c.level === 'high') {
            <p-tag [value]="'assetDetail.dnsCheck.colgante' | transloco" severity="danger" icon="bi bi-exclamation-octagon" data-dns-level="high" />
          } @else if (c.level === 'info') {
            <p-tag [value]="'assetDetail.dnsCheck.ip_desconocida' | transloco" severity="secondary" icon="bi bi-question-circle" data-dns-level="info" />
          } @else {
            <p-tag [value]="'assetDetail.dnsCheck.correcto' | transloco" severity="success" icon="bi bi-check-circle" data-dns-level="ok" />
          }
          @if (c.takeoverService) {
            <p-tag [value]="('assetDetail.dnsCheck.servicio' | transloco) + c.takeoverService" severity="danger" />
          }
          @if (c.ambiguous) {
            <p-tag [value]="'assetDetail.dnsCheck.varios_assets_con_esa' | transloco" severity="warn" />
          }
        </p>
        <p class="reason" data-dns-reason>{{ reasonText[c.reason] }}</p>
        <dl>
          <dt>{{ 'assetDetail.dnsCheck.destino' | transloco }}</dt>
          <dd><code>{{ c.target }}</code></dd>
          <dt>{{ 'assetDetail.dnsCheck.comprobado' | transloco }}</dt>
          <dd>{{ c.checkedAt | date: 'short' }}</dd>
          @if (c.accepted; as a) {
            <dt>{{ 'assetDetail.dnsCheck.marcado_como_esperado' | transloco }}</dt>
            <dd>{{ a.at | date: 'short' }}@if (a.by) { · {{ a.by }} }</dd>
          }
        </dl>
        @if (canEdit && c.level) {
          <div class="actions">
            @if (c.accepted) {
              <p-button [label]="'assetDetail.dnsCheck.reabrir_el_aviso' | transloco" icon="bi bi-arrow-counterclockwise" size="small"
                severity="secondary" [text]="true" [loading]="busy()" (onClick)="reopen()" data-action="reopen-dns" />
            } @else {
              <p-button [label]="'assetDetail.dnsCheck.marcar_como_esperado' | transloco" icon="bi bi-check2-circle" size="small"
                severity="secondary" [loading]="busy()" (onClick)="accept()" data-action="accept-dns" />
              @if (c.level === 'info' && c.sameTarget > 1) {
                <p-button [label]="('assetDetail.dnsCheck.marcar_los' | transloco) + c.sameTarget + ('assetDetail.dnsCheck.que_apuntan_a' | transloco) + c.target" icon="bi bi-check2-all"
                  size="small" severity="secondary" [text]="true" [loading]="busy()" (onClick)="acceptTarget(c.target)"
                  data-action="accept-dns-target" />
              }
            }
          </div>
        }
      </p-card>
    }
  `,
  styles: `
    dl {
      display: grid;
      grid-template-columns: max-content 1fr;
      gap: 0.4rem 1rem;
      margin: 0;
    }
    dt {
      color: var(--p-text-muted-color);
    }
    dd {
      margin: 0;
      overflow-wrap: anywhere;
    }
    .reason {
      margin: 0 0 0.5rem;
      line-height: 1.45;
    }
    .usage-line {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
      margin: 0 0 0.5rem;
    }
    .actions {
      margin-top: 0.75rem;
      display: flex;
      flex-wrap: wrap;
      gap: 0.25rem 0.5rem;
    }
    code {
      overflow-wrap: anywhere;
    }
  `,
})
export class DnsCheckCard {
  private readonly api = inject(DomainsApi);
  private readonly messages = inject(MessageService);
  protected readonly canEdit = inject(AuthService).can('assets.write');
  protected readonly reasonText = DNS_REASON_TEXT;
  readonly assetId = input.required<string>();

  protected readonly check = signal<DnsRecordCheck | null>(null);
  protected readonly busy = signal(false);

  constructor() {
    effect((onCleanup) => {
      const sub = this.api.dnsCheck(this.assetId()).subscribe({
        next: (c) => this.check.set(c),
        error: () => this.check.set(null),
      });
      onCleanup(() => sub.unsubscribe());
    });
  }

  protected accept(): void {
    this.run(this.api.acceptDnsCheck(this.assetId()), translate('assetDetail.dnsCheck.marcado_como_esperado'));
  }

  /** Solo los informativos (una IP pública conocida); los de prioridad alta, uno a uno. */
  protected acceptTarget(target: string): void {
    this.busy.set(true);
    this.api.acceptDnsTarget(target).subscribe({
      next: ({ accepted }) => {
        this.messages.add({
          severity: 'success',
          summary: translate('assetDetail.dnsCheck.como_esperados', { accepted, marcados: accepted === 1 ? translate('assetDetail.dnsCheck.registro_marcado') : translate('assetDetail.dnsCheck.registros_marcados') }),
          detail: translate('assetDetail.dnsCheck.los_que_apuntan_a', { target }),
          life: 4000,
        });
        this.api.dnsCheck(this.assetId()).subscribe((c) => {
          this.busy.set(false);
          this.check.set(c);
        });
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.messages.add({
          severity: 'error',
          summary: translate('assetDetail.dnsCheck.error'),
          detail: apiErrorMessage(err, translate('assetDetail.dnsCheck.no_se_pudieron_marcar')),
          life: 6000,
        });
      },
    });
  }

  protected reopen(): void {
    this.run(this.api.reopenDnsCheck(this.assetId()), translate('assetDetail.dnsCheck.aviso_reabierto'));
  }

  private run(request: ReturnType<DomainsApi['acceptDnsCheck']>, summary: string): void {
    this.busy.set(true);
    request.subscribe({
      next: (c) => {
        this.busy.set(false);
        this.check.set(c);
        this.messages.add({ severity: 'success', summary, life: 3000 });
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.messages.add({
          severity: 'error',
          summary: translate('assetDetail.dnsCheck.error'),
          detail: apiErrorMessage(err, translate('assetDetail.dnsCheck.no_se_pudo_cambiar')),
          life: 6000,
        });
      },
    });
  }
}

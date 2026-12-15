import { TranslocoPipe } from '@jsverse/transloco';
import { Component, inject, signal, type OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import type { VaultStatus } from '@infraward/shared-types';
import { MessageModule } from '@openng/optimus-ui/message';
import { VaultApi } from '../../core/api/vault-api';
import { AuthService } from '../../core/auth/auth.service';
import { VaultEntries } from './vault-entries';

/**
 * Caja fuerte de credenciales (QoL-7, DESIGN §19): las credenciales que usa una persona (consola de
 * emergencia, paneles web, IPMI…) y que InfraWard nunca usa para conectarse.
 */
@Component({
  selector: 'app-vault-page',
  imports: [TranslocoPipe, RouterLink, MessageModule, VaultEntries],
  template: `
    <header class="page-head">
      <div>
        <h1><i class="bi bi-safe2" aria-hidden="true"></i> {{ 'vault.page.caja_fuerte' | transloco }}</h1>
        <p class="muted">
          {{ 'vault.page.credenciales_para_personas_la' | transloco }}
          @if (auth.can('vault.admin')) {
            {{ 'vault.page.revelar_una_pide_confirmar' | transloco }}
          } @else {
            {{ 'vault.page.puedes_guardarlas_y_cambiarlas' | transloco }}
          }
        </p>
      </div>
    </header>
    @if (status(); as s) {
      @if (s.provider === 'none') {
        <p-message severity="warn" icon="bi bi-exclamation-triangle" data-block="not-configured">
          {{ 'vault.page.la_caja_fuerte_no' | transloco }} <code>VAULT_PROVIDER</code> {{ 'vault.page.en_la_api_ver' | transloco }}
          @if (auth.can('vault.admin')) {
            <a routerLink="/settings" [queryParams]="{ tab: 'vault' }">{{ 'vault.page.ajustes_caja_fuerte' | transloco }}</a>).
          } @else {
            {{ 'vault.page.ajustes_caja_fuerte_con' | transloco }}
          }
        </p-message>
      } @else if (!s.healthy) {
        <p-message severity="error" icon="bi bi-exclamation-octagon">
          {{ 'vault.page.el_almacen_de_la' | transloco: { local: (s.provider === 'openbao' ? 'OpenBao' : 'local') } }}
        </p-message>
      }
    }
    <app-vault-entries />
  `,
  styles: `
    h1 {
      margin: 0.5rem 0 0.25rem;
      font-size: 1.5rem;
    }
    .muted {
      color: var(--p-text-muted-color);
      margin: 0;
      max-width: 60rem;
    }
    p-message {
      display: block;
      margin-bottom: 0.75rem;
    }
  `,
})
export class VaultPage implements OnInit {
  private readonly api = inject(VaultApi);
  protected readonly auth = inject(AuthService);
  protected readonly status = signal<VaultStatus | null>(null);

  ngOnInit(): void {
    this.api.status().subscribe({ next: (s) => this.status.set(s), error: () => undefined });
  }
}

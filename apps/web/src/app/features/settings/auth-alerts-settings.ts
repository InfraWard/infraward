import { TranslocoPipe, translate } from '@jsverse/transloco';
import { Component, inject, signal, type OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import {
  AUTH_FAIL_BURST_MAX,
  AUTH_FAIL_WINDOW_MAX,
  type AuthAlertSettings,
} from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { CheckboxModule } from '@openng/optimus-ui/checkbox';
import { InputNumberModule } from '@openng/optimus-ui/inputnumber';
import { MessageModule } from '@openng/optimus-ui/message';
import { AuthEventsApi } from '../../core/api/auth-events-api';
import { AuthService } from '../../core/auth/auth.service';
import { apiErrorMessage } from '../../shared/api-errors';

/**
 * Ajustes > Inventario > Avisos de accesos (issue #11): qué accesos a los servidores avisan
 * (ráfagas de fallos de SSH, root, red nueva, sudo, claves). Se activan o no por asset, etiqueta
 * o proyecto en la política de inventario. Editable con `policy.write`.
 */
@Component({
  selector: 'app-auth-alerts-settings',
  imports: [TranslocoPipe, FormsModule, ButtonModule, CardModule, CheckboxModule, InputNumberModule, MessageModule],
  template: `
    <p-card styleClass="block" data-block="auth-alerts">
      <ng-template #title>{{ 'settings.authAlertsSettings.avisos_de_accesos' | transloco }}</ng-template>
      <p class="text-muted intro">
        {{ 'settings.authAlertsSettings.en_cada_recoleccion_se' | transloco }}
      </p>
      @if (value(); as v) {
        <div class="rules">
          <div class="row">
            <label for="authBurst">{{ 'settings.authAlertsSettings.rafaga_intentos_fallidos_de' | transloco }}</label>
            <p-inputnumber inputId="authBurst" [ngModel]="v.failBurst" (ngModelChange)="patch({ failBurst: $event })"
              [min]="1" [max]="burstMax" [disabled]="!canEdit" size="small" [inputStyle]="{ width: '6rem' }" />
            <label for="authWindow">{{ 'settings.authAlertsSettings.en' | transloco }}</label>
            <p-inputnumber inputId="authWindow" [ngModel]="v.failWindowMinutes"
              (ngModelChange)="patch({ failWindowMinutes: $event })" [min]="1" [max]="windowMax"
              [disabled]="!canEdit" size="small" [inputStyle]="{ width: '5rem' }" suffix=" min" />
          </div>
          <div class="row">
            <p-checkbox inputId="authRoot" [binary]="true" [ngModel]="v.rootLogin" (ngModelChange)="patch({ rootLogin: $event })" [disabled]="!canEdit" />
            <label for="authRoot">{{ 'settings.authAlertsSettings.login_de_root_por' | transloco }}</label>
          </div>
          <div class="row">
            <p-checkbox inputId="authNew" [binary]="true" [ngModel]="v.newSource" (ngModelChange)="patch({ newSource: $event })" [disabled]="!canEdit" />
            <label for="authNew">{{ 'settings.authAlertsSettings.login_desde_una_red' | transloco }}</label>
          </div>
          <div class="row">
            <p-checkbox inputId="authSudo" [binary]="true" [ngModel]="v.sudo" (ngModelChange)="patch({ sudo: $event })" [disabled]="!canEdit" />
            <label for="authSudo">{{ 'settings.authAlertsSettings.sudo_fallido_o_de' | transloco }}</label>
          </div>
          <div class="row">
            <p-checkbox inputId="authKeys" [binary]="true" [ngModel]="v.keys" (ngModelChange)="patch({ keys: $event })" [disabled]="!canEdit" />
            <label for="authKeys">{{ 'settings.authAlertsSettings.claves_anadidas_o_quitadas' | transloco }}</label>
          </div>
        </div>
        @if (canEdit) {
          <p-button [label]="'settings.authAlertsSettings.guardar' | transloco" icon="bi bi-check-lg" size="small" [disabled]="!dirty()" [loading]="busy()"
            (onClick)="save()" data-action="save-auth-alerts" />
        }
      }
      @if (error(); as message) {
        <p-message severity="error" icon="bi bi-exclamation-triangle">{{ message }}</p-message>
      }
    </p-card>
  `,
  styles: `
    .intro {
      margin: 0 0 0.75rem;
    }
    .rules {
      display: grid;
      gap: 0.5rem;
      margin-bottom: 0.75rem;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }
  `,
})
export class AuthAlertsSettings implements OnInit {
  private readonly api = inject(AuthEventsApi);
  private readonly messages = inject(MessageService);
  protected readonly canEdit = inject(AuthService).can('policy.write');
  protected readonly burstMax = AUTH_FAIL_BURST_MAX;
  protected readonly windowMax = AUTH_FAIL_WINDOW_MAX;

  protected readonly value = signal<AuthAlertSettings | null>(null);
  protected readonly dirty = signal(false);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);

  ngOnInit(): void {
    this.api.settings().subscribe({
      next: (v) => this.value.set(v),
      error: (err: unknown) => this.error.set(apiErrorMessage(err, translate('settings.authAlertsSettings.no_se_pudieron_leer'))),
    });
  }

  protected patch(change: Partial<AuthAlertSettings>): void {
    const v = this.value();
    if (!v) return;
    this.value.set({ ...v, ...change });
    this.dirty.set(true);
  }

  protected save(): void {
    const v = this.value();
    if (!v) return;
    this.busy.set(true);
    this.error.set(null);
    this.api.saveSettings(v).subscribe({
      next: (saved) => {
        this.value.set(saved);
        this.dirty.set(false);
        this.busy.set(false);
        this.messages.add({ severity: 'success', summary: translate('settings.authAlertsSettings.reglas_de_avisos_de') });
      },
      error: (err: unknown) => {
        this.busy.set(false);
        this.error.set(apiErrorMessage(err, translate('settings.authAlertsSettings.no_se_pudieron_guardar')));
      },
    });
  }
}

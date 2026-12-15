import { TranslocoPipe } from '@jsverse/transloco';
import { Component, inject } from '@angular/core';
import { Router } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { HOME_URL } from '../../core/auth/auth.guards';
import { AuthService } from '../../core/auth/auth.service';
import { BrandMark } from '../../shared/brand-mark';
import { MfaSetupFlow } from './mfa-setup-flow';

/**
 * Alta obligada de la verificación en dos pasos (admin local que entró con contraseña y aún no la
 * tiene): hasta completarla, la API no deja hacer nada más.
 */
@Component({
  selector: 'app-mfa-setup-page',
  imports: [TranslocoPipe, ButtonModule, BrandMark, MfaSetupFlow],
  template: `
    <main class="page">
      <section class="card">
        <header>
          <app-brand-mark [size]="36" />
          <h1>{{ 'mfa.setupPage.configura_la_verificacion_en' | transloco }}</h1>
          <p>
            {{ 'mfa.setupPage.los_administradores_tienen_acceso' | transloco }}
          </p>
        </header>
        <app-mfa-setup-flow [account]="auth.user()?.email ?? ''" (done)="finish()" />
        <p-button [label]="'mfa.setupPage.salir' | transloco" severity="secondary" [text]="true" size="small" fluid (onClick)="logout()"
          styleClass="logout" />
      </section>
    </main>
  `,
  styleUrl: './mfa-page.scss',
  styles: `
    .card {
      width: min(34rem, 100%);
    }
    :host ::ng-deep .logout {
      margin-top: 1rem;
    }
  `,
})
export class MfaSetupPage {
  protected readonly auth = inject(AuthService);
  private readonly router = inject(Router);

  protected async finish(): Promise<void> {
    // La sesión ya no exige el alta: se recupera y se entra.
    await this.auth.verify();
    await this.router.navigateByUrl(HOME_URL);
  }

  protected async logout(): Promise<void> {
    if (!(await this.auth.logout())) await this.router.navigate(['/login']);
  }
}

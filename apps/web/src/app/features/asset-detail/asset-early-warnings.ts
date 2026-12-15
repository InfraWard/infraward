import { TranslocoPipe } from '@jsverse/transloco';
import { Component, inject, input } from '@angular/core';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import type { EarlyWarning } from '@infraward/shared-types';
import { MessageModule } from '@openng/optimus-ui/message';
import { catchError, map, of, switchMap } from 'rxjs';
import { AffectedApi } from '../../core/api/affected-api';

/**
 * Avisos tempranos abiertos del asset (issue #5): CVE que un aviso de su distro le atribuye y que
 * Trivy aún no conoce. Sin confirmar; no se enseña nada si no hay.
 */
@Component({
  selector: 'app-asset-early-warnings',
  imports: [TranslocoPipe, RouterLink, MessageModule],
  template: `
    @if (warnings().length) {
      <p-message severity="warn" icon="bi bi-binoculars" styleClass="mb" data-warning="early-warnings">
        <span>
          <strong>{{ 'assetDetail.earlyWarnings.avisos_tempranos_sin_confirmar' | transloco }}</strong>
          @for (w of warnings(); track w.id; let last = $last) {
            <a [routerLink]="['/vulnerabilities', w.vulnerabilityId]"><code>{{ w.vulnerabilityId }}</code></a>
            ({{ w.packageName }}{{ w.fixedVersion ? ('assetDetail.earlyWarnings.se_corrige_en' | transloco) + w.fixedVersion : '' }}){{ last ? '' : ', ' }}
          }
          {{ 'assetDetail.earlyWarnings.trivy_aun_no_los' | transloco }}
          <a routerLink="/vulnerabilities/affected">{{ 'assetDetail.earlyWarnings.ver_todos' | transloco }}</a>
        </span>
      </p-message>
    }
  `,
})
export class AssetEarlyWarnings {
  private readonly api = inject(AffectedApi);

  readonly assetId = input.required<string>();

  protected readonly warnings = toSignal(
    toObservable(this.assetId).pipe(
      switchMap((assetId) =>
        this.api.earlyWarnings({ assetId, state: 'open', limit: 20 }).pipe(
          map((page): EarlyWarning[] => page.items),
          catchError(() => of([] as EarlyWarning[])),
        ),
      ),
    ),
    { initialValue: [] as EarlyWarning[] },
  );
}

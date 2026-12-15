import { TranslocoPipe, translate } from '@jsverse/transloco';
import { Component, inject, signal } from '@angular/core';
import { ConfirmationService, MessageService } from '@openng/optimus-ui/api';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import { OrganizationApi } from '../../core/api/organization-api';
import { AuthService } from '../../core/auth/auth.service';
import { OrganizationStore } from '../../core/organization-store';
import { apiErrorMessage } from '../../shared/api-errors';
import { ColorSwatches } from '../../shared/color-swatches';
import { TagChip } from '../../shared/tag-chip';

/**
 * Tags en Ajustes > Inventario: su color (opcional) y borrarlos de todos los assets; las dos cosas
 * piden `assets.write`.
 */
@Component({
  selector: 'app-tag-colors-settings',
  imports: [TranslocoPipe, ButtonModule, CardModule, ColorSwatches, TagChip, TooltipModule],
  template: `
    <p-card styleClass="block" data-block="tag-colors">
      <ng-template #title>{{ 'settings.tagColorsSettings.tags' | transloco }}</ng-template>
      <p class="text-muted intro">
        {{ 'settings.tagColorsSettings.los_tags_se_ponen' | transloco }}
      </p>
      @if (store.tags().length) {
        <ul class="tags">
          @for (t of store.tags(); track t.tag) {
            <li [attr.data-tag-color]="t.tag">
              <span class="tag">
                <app-tag-chip [tag]="t.tag" [color]="t.color" />
                <span class="text-muted small">{{ t.assets }} {{ t.assets === 1 ? ('settings.tagColorsSettings.asset' | transloco) : ('settings.tagColorsSettings.assets' | transloco) }}</span>
              </span>
              @if (auth.can('assets.write')) {
                <span class="edit" [class.busy]="busy() === t.tag">
                  <app-color-swatches
                    [value]="t.color"
                    (valueChange)="setColor(t.tag, $event)"
                    [label]="('settings.tagColorsSettings.color_del_tag' | transloco) + t.tag"
                  />
                  <p-button
                    icon="bi bi-trash"
                    severity="danger"
                    [text]="true"
                    size="small"
                    [ariaLabel]="('settings.tagColorsSettings.borrar_el_tag' | transloco) + t.tag"
                    [pTooltip]="('settings.tagColorsSettings.borrar' | transloco) + t.tag + ('settings.tagColorsSettings.de_todos_los_assets' | transloco)"
                    data-action="delete-tag"
                    (onClick)="remove(t.tag, t.assets)"
                  />
                </span>
              }
            </li>
          }
        </ul>
      } @else {
        <p class="text-muted">{{ 'settings.tagColorsSettings.aun_no_hay_tags' | transloco }}</p>
      }
    </p-card>
  `,
  styles: `
    .intro {
      margin-top: 0;
    }
    .tags {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 0.6rem;
    }
    li {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem 1rem;
    }
    .tag {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
    }
    .small {
      font-size: 0.85rem;
    }
    .edit {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
    }
    .busy {
      opacity: 0.5;
      pointer-events: none;
    }
  `,
})
export class TagColorsSettings {
  private readonly api = inject(OrganizationApi);
  private readonly messages = inject(MessageService);
  private readonly confirmation = inject(ConfirmationService);
  protected readonly store = inject(OrganizationStore);
  protected readonly auth = inject(AuthService);
  protected readonly busy = signal<string | null>(null);

  constructor() {
    this.store.reloadTags();
  }

  protected remove(tag: string, assets: number): void {
    this.confirmation.confirm({
      header: translate('settings.tagColorsSettings.borrar_el_tag_2', { tag }),
      message:
        assets > 0
          ? translate('settings.tagColorsSettings.se_quita_de_y', { assets, assets1: assets === 1 ? translate('settings.tagColorsSettings.asset') : translate('settings.tagColorsSettings.assets') })
          : translate('settings.tagColorsSettings.ningun_asset_lo_lleva'),
      icon: 'bi bi-trash',
      acceptLabel: translate('settings.tagColorsSettings.borrar_2'),
      rejectLabel: translate('settings.tagColorsSettings.cancelar'),
      acceptButtonProps: { severity: 'danger' },
      rejectButtonProps: { severity: 'secondary', text: true },
      accept: () => {
        this.busy.set(tag);
        this.api.deleteTag(tag).subscribe({
          next: ({ assets: n }) => {
            this.busy.set(null);
            this.store.reloadTags();
            this.messages.add({
              severity: 'success',
              summary: translate('settings.tagColorsSettings.tag_borrado', { tag }),
              detail: translate('settings.tagColorsSettings.quitado_de', { n, assets: n === 1 ? translate('settings.tagColorsSettings.asset') : translate('settings.tagColorsSettings.assets') }),
            });
          },
          error: (err: unknown) => {
            this.busy.set(null);
            this.messages.add({
              severity: 'error',
              summary: translate('settings.tagColorsSettings.no_se_pudo_borrar'),
              detail: apiErrorMessage(err, translate('settings.tagColorsSettings.intentalo_de_nuevo')),
            });
          },
        });
      },
    });
  }

  protected setColor(tag: string, color: string | null): void {
    this.busy.set(tag);
    this.api.setTagColor(tag, color).subscribe({
      next: () => {
        this.busy.set(null);
        this.store.reloadTags();
      },
      error: (err: unknown) => {
        this.busy.set(null);
        this.messages.add({
          severity: 'error',
          summary: translate('settings.tagColorsSettings.no_se_pudo_cambiar'),
          detail: apiErrorMessage(err, translate('settings.tagColorsSettings.intentalo_de_nuevo')),
        });
      },
    });
  }
}

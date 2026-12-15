import { TranslocoPipe, translate } from '@jsverse/transloco';
import { DatePipe } from '@angular/common';
import { Component, input } from '@angular/core';
import type { TrendData } from '@infraward/shared-types';
import { TooltipModule } from '@openng/optimus-ui/tooltip';
import { TrendChart } from './trend-chart';

function approximate(): string {
  return translate('dashboard.trendWidget.approximateHint');
}

@Component({
  selector: 'app-trend-widget',
  imports: [TranslocoPipe, DatePipe, TooltipModule, TrendChart],
  template: `
    @let d = data();
    <p class="dw-meta">
      @if (d.since) {
        <span data-trend-since
          >{{ 'dashboard.trendWidget.datos_desde_el' | transloco: { since: (d.since | date: 'mediumDate') } }}</span
        >
      }
      @if (d.approximate) {
        <span
          class="dw-badge"
          [pTooltip]="approximate"
          tooltipPosition="top"
          tabindex="0"
          data-trend-approximate
        >
          <i class="bi bi-info-circle" aria-hidden="true"></i> {{ 'dashboard.trendWidget.aproximado' | transloco }}
        </span>
      }
      @if (d.ignoredFilters) {
        <span
          class="dw-badge warn"
          [pTooltip]="'dashboard.trendWidget.las_muestras_diarias_solo' | transloco"
          tooltipPosition="top"
          tabindex="0"
        >
          <i class="bi bi-funnel" aria-hidden="true"></i> {{ 'dashboard.trendWidget.solo_por_proyecto' | transloco }}
        </span>
      }
    </p>
    @if (d.points.length) {
      <app-trend-chart [data]="d" />
      @if (d.points.length === 1) {
        <p class="dw-muted">
          {{ 'dashboard.trendWidget.una_sola_muestra_por' | transloco }}
        </p>
      }
    } @else {
      <p class="dw-muted">{{ 'dashboard.trendWidget.aun_no_hay_datos' | transloco }}</p>
    }
  `,
  styles: `
    :host {
      display: flex;
      flex-direction: column;
      min-height: 0;
      flex: 1;
    }
  `,
})
export class TrendWidget {
  readonly data = input.required<TrendData>();
  protected readonly approximate = approximate();
}

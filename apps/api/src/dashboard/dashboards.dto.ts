import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_TYPES,
  DASHBOARD_COLUMNS,
  DASHBOARD_MAX_WIDGETS,
  DASHBOARD_SCHEMA,
  WIDGET_TYPES,
  type AssetType,
  type DashboardDocument,
  type DashboardLayout,
  type DashboardWidget,
  type SaveDashboardRequest,
  type WidgetFilters,
  type WidgetType,
} from '@infraward/shared-types';
import { IsInt, IsObject, Min } from 'class-validator';

// Solo para la documentación: el diseño lo valida `validateDashboardLayout` (shared-types).

export class WidgetFiltersDto implements WidgetFilters {
  @ApiPropertyOptional({ format: 'uuid' })
  projectId?: string;

  @ApiPropertyOptional({ type: [String] })
  tags?: string[];

  @ApiPropertyOptional({ type: [String], enum: ASSET_TYPES })
  types?: AssetType[];

  @ApiPropertyOptional({
    description: 'Saved, but it has no effect yet (there are no sites)',
  })
  site?: string;
}

export class DashboardWidgetDto implements DashboardWidget {
  @ApiProperty({ pattern: '^[A-Za-z0-9_-]{1,40}$' })
  id: string;

  @ApiProperty({ enum: WIDGET_TYPES })
  type: WidgetType;

  @ApiProperty({ minimum: 0, maximum: DASHBOARD_COLUMNS - 1 })
  x: number;

  @ApiProperty({ minimum: 0 })
  y: number;

  @ApiProperty({ minimum: 1, maximum: DASHBOARD_COLUMNS })
  w: number;

  @ApiProperty({ minimum: 1 })
  h: number;

  @ApiPropertyOptional({ maxLength: 80 })
  title?: string;

  @ApiProperty({ type: WidgetFiltersDto })
  filters: WidgetFiltersDto;

  @ApiProperty({
    type: 'object',
    additionalProperties: true,
    description: 'Options of the type (DASHBOARD_WIDGETS catalog)',
  })
  options: Record<string, unknown>;
}

export class DashboardLayoutDto implements DashboardLayout {
  @ApiProperty({ enum: [DASHBOARD_SCHEMA] })
  schema: typeof DASHBOARD_SCHEMA;

  @ApiProperty({ type: [DashboardWidgetDto], maxItems: DASHBOARD_MAX_WIDGETS })
  widgets: DashboardWidgetDto[];
}

export class DashboardDocumentDto implements DashboardDocument {
  @ApiProperty({ type: DashboardLayoutDto })
  layout: DashboardLayoutDto;

  @ApiProperty({
    description: 'No saved dashboard: it is the default one or the template',
  })
  isDefault: boolean;

  @ApiProperty({ description: 'Version to save (0 if it is the default one)' })
  version: number;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  updatedAt: string | null;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Who saved it last',
  })
  updatedBy: string | null;
}

export class SaveDashboardDto implements SaveDashboardRequest {
  @ApiProperty({ type: DashboardLayoutDto })
  @IsObject()
  layout: DashboardLayout;

  @ApiProperty({
    minimum: 0,
    description:
      'The version that was edited (0 if it was the default one); 409 if someone saved first',
  })
  @IsInt()
  @Min(0)
  version: number;
}

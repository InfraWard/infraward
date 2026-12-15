import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_STATUSES,
  ASSET_TYPES,
  ATTENTION_KINDS,
  DASHBOARD_TAGS_MAX,
  DASHBOARD_WIDGETS,
  PRIORITY_BANDS,
  SEVERITIES,
  TREND_METRICS,
  TREND_RANGES,
  type AssetCountsData,
  type AssetType,
  type AttentionData,
  type AttentionItem,
  type AttentionKind,
  type ExpirationItem,
  type ExpirationsData,
  type FixableVulnerabilitiesData,
  type NewVulnerabilitiesData,
  type PendingEnrollmentData,
  type PriorityBand,
  type RecentActivityData,
  type RunningJobsData,
  type Severity,
  type TopVulnerabilitiesData,
  type TrendData,
  type TrendMetric,
  type TrendPoint,
  type TrendRange,
  type TrendSeries,
  type VulnerabilityCountsData,
  type WidgetDataQuery,
  type WidgetType,
} from '@infraward/shared-types';
import { Transform, Type } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  IsUUID,
  Max,
  MaxLength,
  Min,
} from 'class-validator';
import { AssetSummaryDto } from '../assets/assets.dto.js';
import { JobRunSummaryDto } from '../jobs/jobs.dto.js';
import { DashboardVulnerabilityDto } from './dashboard.dto.js';

/** `tag=a&tag=b` (Fastify da un array) o `tag=a` (una cadena). */
const toArray = ({ value }: { value: unknown }): unknown =>
  typeof value === 'string' ? [value] : value;

/** Valores permitidos de una opción `select`/`multi` del catálogo (la misma fuente que la web). */
function choices(type: WidgetType, option: string): string[] {
  const spec = DASHBOARD_WIDGETS[type].options[option];
  return spec && spec.kind !== 'number' ? spec.choices.map((c) => c.value) : [];
}

// --- Peticiones ---

export class WidgetScopeQueryDto implements WidgetDataQuery {
  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Only what belongs to the project (inherited included)',
  })
  @IsOptional()
  @IsUUID()
  projectId?: string;

  @ApiPropertyOptional({
    type: [String],
    description: 'Any of these tags (repeated: `tag=a&tag=b`)',
  })
  @IsOptional()
  @Transform(toArray)
  @ArrayMaxSize(DASHBOARD_TAGS_MAX)
  @IsString({ each: true })
  @MaxLength(255, { each: true })
  tag?: string[];

  @ApiPropertyOptional({
    type: [String],
    enum: ASSET_TYPES,
    description: 'Any of these asset types (repeated)',
  })
  @IsOptional()
  @Transform(toArray)
  @ArrayMaxSize(ASSET_TYPES.length)
  @IsIn(ASSET_TYPES, { each: true })
  type?: AssetType[];
}

export class AssetCountsQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({ enum: ['type', 'status'], default: 'type' })
  @IsOptional()
  @IsIn(choices('asset-counts', 'groupBy'))
  groupBy?: 'type' | 'status';
}

export class PendingEnrollmentQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({
    enum: choices('pending-enrollment', 'limit'),
    default: '0',
  })
  @IsOptional()
  @IsIn(choices('pending-enrollment', 'limit'))
  limit?: string;
}

export class TopVulnerabilitiesQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({
    enum: choices('top-vulnerabilities', 'limit'),
    default: '5',
  })
  @IsOptional()
  @IsIn(choices('top-vulnerabilities', 'limit'))
  limit?: string;

  @ApiPropertyOptional({
    enum: choices('top-vulnerabilities', 'minPriority'),
    default: 'medium',
  })
  @IsOptional()
  @IsIn(choices('top-vulnerabilities', 'minPriority'))
  minPriority?: PriorityBand;
}

export class NewVulnerabilitiesQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({
    enum: choices('new-vulnerabilities', 'since'),
    default: 'lastVisit',
    description: '`lastVisit`: since the user "Mark as seen"',
  })
  @IsOptional()
  @IsIn(choices('new-vulnerabilities', 'since'))
  since?: 'lastVisit' | '7d' | '30d';

  @ApiPropertyOptional({
    enum: choices('new-vulnerabilities', 'limit'),
    default: '5',
  })
  @IsOptional()
  @IsIn(choices('new-vulnerabilities', 'limit'))
  limit?: string;
}

export class AttentionQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({
    type: [String],
    enum: ATTENTION_KINDS,
    description: 'Which warnings (repeated; all by default)',
  })
  @IsOptional()
  @Transform(toArray)
  @ArrayMinSize(1)
  @ArrayMaxSize(ATTENTION_KINDS.length)
  @IsIn(ATTENTION_KINDS, { each: true })
  kinds?: AttentionKind[];
}

export class ExpirationsQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({
    type: [String],
    enum: ['domain', 'certificate'],
    description: 'Which (repeated; both by default)',
  })
  @IsOptional()
  @Transform(toArray)
  @ArrayMinSize(1)
  @ArrayMaxSize(2)
  @IsIn(choices('expirations', 'kinds'), { each: true })
  kinds?: ('domain' | 'certificate')[];

  @ApiPropertyOptional({
    minimum: 1,
    maximum: 730,
    description:
      'Expiring in fewer than these days (by default, the largest warning threshold)',
  })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(730)
  horizonDays?: number;

  @ApiPropertyOptional({ enum: choices('expirations', 'limit'), default: '10' })
  @IsOptional()
  @IsIn(choices('expirations', 'limit'))
  limit?: string;
}

export class RecentActivityQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({
    enum: choices('recent-activity', 'limit'),
    default: '8',
  })
  @IsOptional()
  @IsIn(choices('recent-activity', 'limit'))
  limit?: string;

  @ApiPropertyOptional({
    enum: choices('recent-activity', 'state'),
    default: 'all',
  })
  @IsOptional()
  @IsIn(choices('recent-activity', 'state'))
  state?: 'all' | 'failed' | 'running';
}

export class TrendQueryDto extends WidgetScopeQueryDto {
  @ApiPropertyOptional({ enum: TREND_METRICS, default: 'open-findings' })
  @IsOptional()
  @IsIn(TREND_METRICS)
  metric?: TrendMetric;

  @ApiPropertyOptional({ enum: TREND_RANGES, default: '90d' })
  @IsOptional()
  @IsIn(TREND_RANGES)
  range?: TrendRange;
}

// --- Respuestas ---

export class FixableVulnerabilitiesDataDto implements FixableVulnerabilitiesData {
  @ApiProperty({
    type: 'object',
    properties: Object.fromEntries(
      SEVERITIES.map((s) => [s, { type: 'integer' }]),
    ),
    description:
      'Open findings by severity (non-retired owners that scan)',
  })
  openFindings: Record<Severity, number>;

  @ApiProperty({
    type: 'object',
    properties: { CRITICAL: { type: 'integer' }, HIGH: { type: 'integer' } },
    description: 'Open critical and high findings with a patch',
  })
  fixableFindings: Record<'CRITICAL' | 'HIGH', number>;

  @ApiProperty({ description: 'Distinct CVEs with some open finding' })
  openVulnerabilities: number;
}

export class VulnerabilityCountsDataDto implements VulnerabilityCountsData {
  @ApiProperty({ description: 'Urgent priority CVEs' })
  urgent: number;

  @ApiProperty({ description: 'High priority CVEs' })
  high: number;

  @ApiProperty({ description: 'Medium priority CVEs' })
  medium: number;

  @ApiProperty({ description: 'CVEs in the KEV catalog' })
  kev: number;

  @ApiProperty({ description: 'Distinct CVEs (priority ≥ medium)' })
  cves: number;
}

export class AssetCountsDataDto implements AssetCountsData {
  @ApiProperty({ enum: ['type', 'status'] })
  groupBy: 'type' | 'status';

  @ApiProperty({
    type: 'object',
    additionalProperties: { type: 'integer' },
    description: `By type (${ASSET_TYPES.join(', ')}; without retired) or by status (${ASSET_STATUSES.join(', ')})`,
  })
  counts: AssetCountsData['counts'];

  @ApiProperty()
  total: number;
}

export class PendingEnrollmentDataDto implements PendingEnrollmentData {
  @ApiProperty()
  count: number;

  @ApiProperty({ type: [AssetSummaryDto] })
  assets: AssetSummaryDto[];
}

export class RunningJobsDataDto implements RunningJobsData {
  @ApiProperty({ description: 'Queued or running jobs' })
  count: number;
}

export class TopVulnerabilitiesDataDto implements TopVulnerabilitiesData {
  @ApiProperty({ description: 'CVEs matching the filter' })
  total: number;

  @ApiProperty({ type: [DashboardVulnerabilityDto] })
  items: DashboardVulnerabilityDto[];
}

export class NewVulnerabilitiesDataDto
  extends TopVulnerabilitiesDataDto
  implements NewVulnerabilitiesData
{
  @ApiProperty({ format: 'date-time', description: 'Since when it counts' })
  since: string;

  @ApiProperty({ description: 'Of the new ones, how many are in KEV' })
  kev: number;
}

export class AttentionItemDto implements AttentionItem {
  @ApiProperty({ enum: ATTENTION_KINDS })
  kind: AttentionKind;

  @ApiProperty()
  count: number;

  @ApiProperty({ type: [AssetSummaryDto], description: 'At most 5' })
  assets: AssetSummaryDto[];
}

export class AttentionDataDto implements AttentionData {
  @ApiProperty({
    type: [AttentionItemDto],
    description: 'Only those that have something',
  })
  items: AttentionItemDto[];

  @ApiProperty({
    type: [Number],
    description: 'Expiry warning thresholds (days)',
  })
  expiryWarningDays: number[];
}

export class ExpirationItemDto implements ExpirationItem {
  @ApiProperty({ type: AssetSummaryDto })
  asset: AssetSummaryDto;

  @ApiProperty({ enum: ['domain', 'certificate'] })
  kind: 'domain' | 'certificate';

  @ApiProperty({ format: 'date-time' })
  expiresAt: string;

  @ApiProperty({ description: 'Negative if it already expired' })
  daysLeft: number;
}

export class ExpirationsDataDto implements ExpirationsData {
  @ApiProperty()
  horizonDays: number;

  @ApiProperty({ type: [Number] })
  expiryWarningDays: number[];

  @ApiProperty()
  total: number;

  @ApiProperty({ type: [ExpirationItemDto] })
  items: ExpirationItemDto[];
}

export class RecentActivityDataDto implements RecentActivityData {
  @ApiProperty({ type: [JobRunSummaryDto] })
  items: JobRunSummaryDto[];

  @ApiProperty({ description: 'Queued or running jobs' })
  running: number;
}

export class TrendSeriesDto implements TrendSeries {
  @ApiProperty()
  key: string;

  @ApiProperty()
  label: string;

  @ApiPropertyOptional({ enum: SEVERITIES })
  severity?: Severity;

  @ApiPropertyOptional({ enum: PRIORITY_BANDS })
  band?: PriorityBand;
}

export class TrendPointDto implements TrendPoint {
  @ApiProperty({ format: 'date' })
  day: string;

  @ApiProperty({ type: 'object', additionalProperties: { type: 'integer' } })
  values: Record<string, number>;
}

export class TrendDataDto implements TrendData {
  @ApiProperty({ enum: TREND_METRICS })
  metric: TrendMetric;

  @ApiProperty({ enum: ['day', 'week'] })
  bucket: 'day' | 'week';

  @ApiProperty({
    description:
      'Rebuilt from opened_at/fixed_at: a reopened finding loses its earlier cycles and those of purged assets are missing',
  })
  approximate: boolean;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Since when there are data',
  })
  since: string | null;

  @ApiProperty({ description: 'Has tags or types this metric does not apply' })
  ignoredFilters: boolean;

  @ApiProperty({ type: [TrendSeriesDto] })
  series: TrendSeriesDto[];

  @ApiProperty({ type: [TrendPointDto] })
  points: TrendPointDto[];
}

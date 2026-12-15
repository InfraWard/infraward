import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  INVENTORY_POLICY_SCOPES,
  SCAN_EXCLUDABLE_TYPES,
  SCAN_EXCLUSION_ASSETS_MAX,
  SCAN_EXCLUSION_PATTERN,
  SCAN_EXCLUSION_PATTERN_MAX,
  SCAN_EXCLUSION_PATTERNS_MAX,
  type ScanExcludableType,
  type ScanExclusions,
  NOTIFICATION_KINDS,
  RECONCILE_INTERVAL_MAX,
  RECONCILE_INTERVAL_MIN,
  SNAPSHOT_SOURCES,
  type AssetPolicy,
  type AssetType,
  type CreateInventoryPolicyRequest,
  type EffectiveInventoryPolicy,
  type InventoryPolicyList,
  type InventoryPolicyRule,
  type InventoryPolicyScope,
  type InventoryPolicySource,
  type InventoryPolicyValues,
  type Notification,
  type UiMessage,
  type NotificationItem,
  type NotificationKind,
  type NotificationPage,
  type NotificationUnreadCount,
  type ReconcileRequest,
  type SnapshotChange,
  type SnapshotChangeKind,
  type SnapshotChangeSummary,
  type SnapshotDiff,
  type UpdateInventoryPolicyRequest,
} from '@infraward/shared-types';
import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
  ValidateIf,
  ValidateNested,
  ValidationArguments,
  ValidatorConstraint,
  type ValidatorConstraintInterface,
  Validate,
} from 'class-validator';
import { LABEL } from '../assets/labels.js';

/** 0 (nunca) o entre `RECONCILE_INTERVAL_MIN` y `RECONCILE_INTERVAL_MAX` minutos. */
@ValidatorConstraint({ name: 'reconcileInterval' })
class ReconcileIntervalConstraint implements ValidatorConstraintInterface {
  validate(value: unknown): boolean {
    return (
      value === null ||
      value === undefined ||
      (Number.isInteger(value) &&
        ((value as number) === 0 ||
          ((value as number) >= RECONCILE_INTERVAL_MIN &&
            (value as number) <= RECONCILE_INTERVAL_MAX)))
    );
  }
  defaultMessage(args: ValidationArguments): string {
    return `${args.property} must be 0 (never) or between ${RECONCILE_INTERVAL_MIN} and ${RECONCILE_INTERVAL_MAX} minutes`;
  }
}

const INTERVAL_DOC = {
  type: Number,
  nullable: true,
  description: `Minutes between reconciliations of a root node: 0 = never, ${RECONCILE_INTERVAL_MIN}–${RECONCILE_INTERVAL_MAX}; null = not set (inherited)`,
} as const;

export class InventoryPolicyValuesDto implements InventoryPolicyValues {
  @ApiProperty({ description: 'Minutes between reconciliations (0 = never)' })
  reconcileIntervalMinutes: number;

  @ApiProperty({ description: 'Scan for vulnerabilities (SBOM and Trivy)' })
  scanEnabled: boolean;

  @ApiProperty({
    description: 'Automatic scans; disabled = on demand only',
  })
  scanPeriodic: boolean;

  @ApiProperty({ description: 'Access alerts (authentication log, issue #11)' })
  authAlerts: boolean;
}

/** Lo que una regla excluye del escaneo (QoL-6b). */
export class ScanExclusionsDto implements ScanExclusions {
  @ApiPropertyOptional({
    enum: SCAN_EXCLUDABLE_TYPES,
    isArray: true,
    description:
      'Types that are not scanned (the only scanned ones: images, servers and CTs)',
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(SCAN_EXCLUDABLE_TYPES.length)
  @IsIn(SCAN_EXCLUDABLE_TYPES, { each: true })
  types?: ScanExcludableType[];

  @ApiPropertyOptional({
    type: [String],
    maxItems: SCAN_EXCLUSION_PATTERNS_MAX,
    description:
      'Glob patterns (`*`, `?`) on the display or discovered name, case-insensitive',
    example: ['bitnami/*', '*-test'],
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(SCAN_EXCLUSION_PATTERNS_MAX)
  @IsString({ each: true })
  @MaxLength(SCAN_EXCLUSION_PATTERN_MAX, { each: true })
  @Matches(SCAN_EXCLUSION_PATTERN, { each: true })
  namePatterns?: string[];

  @ApiPropertyOptional({
    type: [String],
    format: 'uuid',
    maxItems: SCAN_EXCLUSION_ASSETS_MAX,
    description: 'Specific assets',
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(SCAN_EXCLUSION_ASSETS_MAX)
  @IsUUID('all', { each: true })
  assetIds?: string[];
}

export class InventoryPolicySourceDto {
  @ApiProperty({
    enum: ['own', 'inherited', 'tag', 'project', 'holders', 'global', 'excluded'],
  })
  kind: InventoryPolicySource['kind'];

  @ApiPropertyOptional({
    description:
      'excluded: rule that excludes it (`kind` own, inherited, tag, project or global, with its id)',
  })
  by?: Record<string, string>;

  @ApiPropertyOptional({
    description:
      'excluded: why (`kind` type, pattern or asset, with the type, the pattern or the asset)',
  })
  match?: Record<string, string>;

  @ApiPropertyOptional({
    format: 'uuid',
    description:
      'excluded, for an image: the host or container using it whose rule leaves it out',
  })
  holderId?: string;

  @ApiPropertyOptional({ description: 'excluded: name of that holder' })
  holderName?: string;

  @ApiPropertyOptional({
    format: 'uuid',
    description: 'inherited: ancestor with the rule',
  })
  assetId?: string;

  @ApiPropertyOptional({ description: 'inherited: name of the ancestor' })
  assetName?: string;

  @ApiPropertyOptional({ description: 'tag: tag with the rule' })
  tag?: string;

  @ApiPropertyOptional({
    format: 'uuid',
    description: 'project: project with the rule',
  })
  projectId?: string;

  @ApiPropertyOptional({ description: 'project: name of the project' })
  projectName?: string;
}

export class InventoryPolicySourcesDto {
  @ApiProperty({ type: InventoryPolicySourceDto })
  reconcileIntervalMinutes: InventoryPolicySourceDto;

  @ApiProperty({ type: InventoryPolicySourceDto })
  scanEnabled: InventoryPolicySourceDto;

  @ApiProperty({ type: InventoryPolicySourceDto })
  scanPeriodic: InventoryPolicySourceDto;

  @ApiProperty({ type: InventoryPolicySourceDto })
  authAlerts: InventoryPolicySourceDto;
}

export class EffectiveInventoryPolicyDto implements EffectiveInventoryPolicy {
  @ApiProperty({ type: InventoryPolicyValuesDto })
  values: InventoryPolicyValuesDto;

  @ApiProperty({ type: InventoryPolicySourcesDto })
  sources: Record<keyof InventoryPolicyValues, InventoryPolicySource>;
}

export class InventoryPolicyRuleDto implements InventoryPolicyRule {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: INVENTORY_POLICY_SCOPES })
  scope: InventoryPolicyScope;

  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  assetId: string | null;

  @ApiPropertyOptional({ type: String, nullable: true })
  assetName?: string | null;

  @ApiProperty({ type: String, nullable: true })
  tag: string | null;

  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  projectId: string | null;

  @ApiPropertyOptional({ type: String, nullable: true })
  projectName?: string | null;

  @ApiProperty(INTERVAL_DOC)
  reconcileIntervalMinutes: number | null;

  @ApiProperty({ type: Boolean, nullable: true })
  scanEnabled: boolean | null;

  @ApiProperty({ type: Boolean, nullable: true })
  scanPeriodic: boolean | null;

  @ApiProperty({ type: Boolean, nullable: true })
  authAlerts: boolean | null;

  @ApiProperty({ type: ScanExclusionsDto, nullable: true })
  scanExclusions: ScanExclusions | null;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt: string;
}

export class InventoryPolicyListDto implements InventoryPolicyList {
  @ApiProperty({ type: InventoryPolicyRuleDto })
  global: InventoryPolicyRuleDto;

  @ApiProperty({ type: [InventoryPolicyRuleDto] })
  rules: InventoryPolicyRuleDto[];
}

/** Campos de una regla de asset, etiqueta o proyecto: null = no lo fija; ausente = no se cambia. */
export class InventoryPolicyFieldsDto implements UpdateInventoryPolicyRequest {
  @ApiPropertyOptional({
    type: ScanExclusionsDto,
    nullable: true,
    description: 'What it excludes from scanning (null or empty = nothing)',
  })
  @ValidateIf((_o, v) => v !== null)
  @IsOptional()
  @ValidateNested()
  @Type(() => ScanExclusionsDto)
  scanExclusions?: ScanExclusionsDto | null;

  @ApiPropertyOptional(INTERVAL_DOC)
  @IsOptional()
  @Validate(ReconcileIntervalConstraint)
  reconcileIntervalMinutes?: number | null;

  @ApiPropertyOptional({ type: Boolean, nullable: true })
  @ValidateIf((_o, v) => v !== null)
  @IsOptional()
  @IsBoolean()
  scanEnabled?: boolean | null;

  @ApiPropertyOptional({ type: Boolean, nullable: true })
  @ValidateIf((_o, v) => v !== null)
  @IsOptional()
  @IsBoolean()
  scanPeriodic?: boolean | null;

  @ApiPropertyOptional({ type: Boolean, nullable: true })
  @ValidateIf((_o, v) => v !== null)
  @IsOptional()
  @IsBoolean()
  authAlerts?: boolean | null;
}

export class CreateInventoryPolicyDto
  extends InventoryPolicyFieldsDto
  implements CreateInventoryPolicyRequest
{
  @ApiProperty({ enum: ['asset', 'tag', 'project'] })
  @IsIn(['asset', 'tag', 'project'])
  scope: 'asset' | 'tag' | 'project';

  @ApiPropertyOptional({ format: 'uuid', description: 'Only scope=asset' })
  @ValidateIf((o: CreateInventoryPolicyDto) => o.scope === 'asset')
  @IsUUID()
  assetId?: string;

  @ApiPropertyOptional({ description: 'Only scope=tag' })
  @ValidateIf((o: CreateInventoryPolicyDto) => o.scope === 'tag')
  @IsString()
  @MaxLength(64)
  @Matches(LABEL)
  tag?: string;

  @ApiPropertyOptional({ format: 'uuid', description: 'Only scope=project' })
  @ValidateIf((o: CreateInventoryPolicyDto) => o.scope === 'project')
  @IsUUID()
  projectId?: string;
}

/** La global fija siempre los tres campos. */
export class UpdateGlobalPolicyDto implements Partial<InventoryPolicyValues> {
  @ApiPropertyOptional({
    description: `0 (never) or ${RECONCILE_INTERVAL_MIN}–${RECONCILE_INTERVAL_MAX} minutes`,
  })
  @IsOptional()
  @IsInt()
  @Validate(ReconcileIntervalConstraint)
  reconcileIntervalMinutes?: number;

  @ApiPropertyOptional()
  @IsOptional()
  @IsBoolean()
  scanEnabled?: boolean;

  @ApiPropertyOptional()
  @IsOptional()
  @IsBoolean()
  scanPeriodic?: boolean;

  @ApiPropertyOptional()
  @IsOptional()
  @IsBoolean()
  authAlerts?: boolean;

  @ApiPropertyOptional({
    type: ScanExclusionsDto,
    nullable: true,
    description: 'What is excluded from scanning in the whole inventory',
  })
  @ValidateIf((_o, v) => v !== null)
  @IsOptional()
  @ValidateNested()
  @Type(() => ScanExclusionsDto)
  scanExclusions?: ScanExclusionsDto | null;
}

export class AssetRefDto {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty()
  name: string;
}

export class AssetPolicyDto implements AssetPolicy {
  @ApiProperty({ type: EffectiveInventoryPolicyDto })
  effective: EffectiveInventoryPolicyDto;

  @ApiProperty({ type: InventoryPolicyRuleDto, nullable: true })
  rule: InventoryPolicyRuleDto | null;

  @ApiProperty({
    type: AssetRefDto,
    nullable: true,
    description: 'Root node that reconciles it (itself if it is a root)',
  })
  reconcileRoot: AssetRefDto | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  reconciledAt: string | null;

  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    description: 'Only roots with an interval: the next one planned',
  })
  nextReconcileAt: string | null;
}

export class ReconcileRequestDto implements ReconcileRequest {
  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Only this root node (ignoring the interval)',
  })
  @IsOptional()
  @IsUUID()
  assetId?: string;
}

// --- Diff de snapshots ---

export class SnapshotChangeDto implements SnapshotChange {
  @ApiProperty({ example: 'packages[openssl:amd64].version' })
  path: string;

  @ApiProperty({ enum: ['added', 'removed', 'changed'] })
  kind: SnapshotChangeKind;

  @ApiPropertyOptional({ description: 'Previous value (JSON)' })
  before?: unknown;

  @ApiPropertyOptional({ description: 'Valor nuevo (JSON)' })
  after?: unknown;
}

export class SnapshotChangeSummaryDto implements SnapshotChangeSummary {
  @ApiProperty({ example: 'packages' })
  section: string;

  @ApiProperty()
  added: number;

  @ApiProperty()
  removed: number;

  @ApiProperty()
  changed: number;
}

export class SnapshotDiffDto implements SnapshotDiff {
  @ApiProperty({ type: [SnapshotChangeDto] })
  changes: SnapshotChangeDto[];

  @ApiProperty({ type: [SnapshotChangeSummaryDto] })
  summary: SnapshotChangeSummaryDto[];

  @ApiProperty({ description: 'The list of changes was cut' })
  truncated: boolean;
}

export const SNAPSHOT_SOURCE_DOC = {
  enum: SNAPSHOT_SOURCES,
  description: 'Collection (Ansible) or discovery',
} as const;

// --- Notificaciones ---

export class NotificationItemDto implements NotificationItem {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty()
  name: string;

  @ApiProperty()
  type: AssetType;
}

export class NotificationDto implements Notification {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: NOTIFICATION_KINDS })
  kind: NotificationKind;

  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  assetId: string | null;

  @ApiProperty({ type: String, nullable: true })
  assetName: string | null;

  @ApiProperty({ description: 'In English (alert channels and fallback)' })
  message: string;

  @ApiProperty({
    type: 'object',
    nullable: true,
    additionalProperties: true,
    description: 'The same text as a shared-types key and its params, to render it in the reader\'s language',
  })
  text: UiMessage | null;

  @ApiProperty({ type: [NotificationItemDto] })
  items: NotificationItemDto[];

  @ApiProperty({ description: 'Total affected assets' })
  total: number;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;

  @ApiProperty({ description: 'After the last "Mark as read"' })
  unread: boolean;
}

export class NotificationPageDto implements NotificationPage {
  @ApiProperty({ type: [NotificationDto] })
  items: NotificationDto[];

  @ApiProperty()
  total: number;

  @ApiProperty()
  unread: number;
}

export class NotificationUnreadCountDto implements NotificationUnreadCount {
  @ApiProperty()
  unread: number;
}

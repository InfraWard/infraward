import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  AFFECTED_STATES,
  ASSET_TYPES,
  EARLY_WARNING_STATES,
  RESCAN_ASSETS_MAX,
  SEVERITIES,
  type AffectedSearchItem,
  type AffectedSearchQuery,
  type AffectedSearchResult,
  type AffectedState,
  type AssetType,
  type CveWatchFeedStatus,
  type CveWatchSettings,
  type EarlyWarning,
  type EarlyWarningPage,
  type EarlyWarningQuery,
  type EarlyWarningState,
  type KernelUse,
  type RescanAssetsRequest,
  type Severity,
} from '@infraward/shared-types';
import { Transform, Type } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
} from 'class-validator';

const trim = ({ value }: { value: unknown }) =>
  typeof value === 'string' ? value.trim() || undefined : value;

/** Versión de un paquete: lo que admiten dpkg, rpm y apk (sin espacios). */
const VERSION = /^[A-Za-z0-9.+~^:_-]{1,200}$/;

export class AffectedSearchQueryDto implements AffectedSearchQuery {
  @ApiProperty({ example: 'linux', description: 'Package or source package' })
  @Transform(trim)
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  @Matches(/^[A-Za-z0-9.+_@/:-]+$/, { message: 'package is not a valid package name' })
  package: string;

  @ApiPropertyOptional({ example: 'ubuntu' })
  @IsOptional()
  @Transform(trim)
  @IsString()
  @Matches(/^[a-z0-9-]{1,32}$/i)
  osFamily?: string;

  @ApiPropertyOptional({ example: '24.04' })
  @IsOptional()
  @Transform(trim)
  @IsString()
  @Matches(/^[A-Za-z0-9._-]{1,32}$/)
  osVersion?: string;

  @ApiPropertyOptional({ example: '0' })
  @IsOptional()
  @Transform(trim)
  @Matches(VERSION)
  introduced?: string;

  @ApiPropertyOptional({ example: '6.8.0-50.50' })
  @IsOptional()
  @Transform(trim)
  @Matches(VERSION)
  fixed?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @Transform(trim)
  @Matches(VERSION)
  lastAffected?: string;
}

export class AffectedSearchItemDto implements AffectedSearchItem {
  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty()
  assetName: string;

  @ApiProperty({ enum: ASSET_TYPES })
  assetType: AssetType;

  @ApiProperty()
  packageName: string;

  @ApiProperty({ type: String, nullable: true })
  srcName: string | null;

  @ApiProperty()
  version: string;

  @ApiProperty({ example: 'deb' })
  ecosystem: string;

  @ApiProperty({ type: String, nullable: true })
  osFamily: string | null;

  @ApiProperty({ type: String, nullable: true })
  osName: string | null;

  @ApiProperty({ enum: AFFECTED_STATES })
  state: AffectedState;

  @ApiProperty({ enum: ['running', 'other', 'aux', 'guest'], nullable: true })
  kernel: KernelUse | null;

  @ApiProperty({ type: String, nullable: true })
  runningKernel: string | null;
}

export class AffectedSearchResultDto implements AffectedSearchResult {
  @ApiProperty({ type: [AffectedSearchItemDto] })
  items: AffectedSearchItemDto[];

  @ApiProperty()
  assets: number;

  @ApiProperty()
  affectedAssets: number;

  @ApiProperty()
  truncated: boolean;
}

export class RescanAssetsDto implements RescanAssetsRequest {
  @ApiProperty({ type: [String], format: 'uuid', maxItems: RESCAN_ASSETS_MAX })
  @ArrayMinSize(1)
  @ArrayMaxSize(RESCAN_ASSETS_MAX)
  @IsUUID('all', { each: true })
  assetIds: string[];
}

export class EarlyWarningDto implements EarlyWarning {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty()
  assetName: string;

  @ApiProperty({ enum: ASSET_TYPES })
  assetType: AssetType;

  @ApiProperty({ example: 'CVE-2026-98432' })
  vulnerabilityId: string;

  @ApiProperty({ example: 'UBUNTU-CVE-2026-98432' })
  advisoryId: string;

  @ApiProperty({ example: 'Ubuntu:24.04:LTS' })
  osvEcosystem: string;

  @ApiProperty()
  packageName: string;

  @ApiProperty()
  installedVersion: string;

  @ApiProperty({ type: String, nullable: true })
  fixedVersion: string | null;

  @ApiProperty({ enum: SEVERITIES, nullable: true })
  severity: Severity | null;

  @ApiProperty({ type: String, nullable: true })
  summary: string | null;

  @ApiProperty({ enum: EARLY_WARNING_STATES })
  state: EarlyWarningState;

  @ApiProperty({ type: String, nullable: true })
  resolution: string | null;

  @ApiProperty({ format: 'date-time' })
  detectedAt: string;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  resolvedAt: string | null;
}

export class EarlyWarningPageDto implements EarlyWarningPage {
  @ApiProperty({ type: [EarlyWarningDto] })
  items: EarlyWarningDto[];

  @ApiProperty()
  total: number;
}

export class EarlyWarningQueryDto implements EarlyWarningQuery {
  @ApiPropertyOptional({ enum: EARLY_WARNING_STATES })
  @IsOptional()
  @IsIn(EARLY_WARNING_STATES)
  state?: EarlyWarningState;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID()
  assetId?: string;

  @ApiPropertyOptional({ minimum: 1, maximum: 200, default: 50 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(200)
  limit?: number;

  @ApiPropertyOptional({ minimum: 0, default: 0 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  offset?: number;
}

export class CveWatchSettingsDto implements CveWatchSettings {
  @ApiProperty()
  @IsBoolean()
  enabled: boolean;

  @ApiProperty({ enum: SEVERITIES })
  @IsIn(SEVERITIES)
  minSeverity: Severity;

  @ApiProperty({ description: 'Include advisories without severity (Debian ones do not have it)' })
  @IsBoolean()
  includeUnrated: boolean;

  @ApiProperty({ description: 'Only CVEs already in CISA KEV' })
  @IsBoolean()
  kevOnly: boolean;
}

export class CveWatchFeedStatusDto implements CveWatchFeedStatus {
  @ApiProperty({ example: 'Ubuntu' })
  ecosystem: string;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  cursor: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  checkedAt: string | null;

  @ApiProperty({ type: String, nullable: true })
  lastError: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  lastErrorAt: string | null;
}

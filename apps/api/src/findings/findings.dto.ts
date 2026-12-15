import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_STATUSES,
  ASSET_TYPES,
  FINDING_STATUSES,
  IMAGE_SCAN_STATUSES,
  SEVERITIES,
  type AffectedAsset,
  type AssetFindingsPage,
  type AssetVulnerabilitiesPage,
  type AssetStatus,
  type AssetType,
  type ContainerImageSummary,
  type Finding,
  type FindingListQuery,
  type FindingSearchResult,
  type FindingStatus,
  type ImageScanSource,
  type ImageScanStatus,
  type Page,
  type ScanAssetResponse,
  type Severity,
  type VulnerabilityGroup,
  type VulnerablePackage,
  type PublicExposure,
  type VulnerabilitySummary,
  SEARCH_QUERY_INPUT_MAX,
  HIDDEN_REASONS,
  PRIORITY_BANDS,
  type HiddenReason,
  type NoiseReason,
  type PriorityBand,
  type VulnerabilitiesPage,
} from '@infraward/shared-types';
import { Transform, Type } from 'class-transformer';
import {
  IsBoolean,
  IsIn,
  IsISO8601,
  IsNumber,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';
import { PageQueryDto } from '../assets/assets.dto.js';
import { EnqueueJobResponseDto } from '../jobs/jobs.dto.js';
import {
  HIDDEN_PROPERTY,
  HiddenCountsDto,
  NOISE_REASON_PROPERTY,
  PriorityInfoDto,
} from './priority.dto.js';
import { SbomSummaryDto } from './sboms.dto.js';
import {
  ACCEPTANCE_PROPERTY,
  FindingAcceptanceDto,
} from './finding-acceptance.dto.js';

export class FindingListQueryDto
  extends PageQueryDto
  implements FindingListQuery
{
  @ApiPropertyOptional({ enum: FINDING_STATUSES })
  @IsOptional()
  @IsIn(FINDING_STATUSES)
  status?: FindingStatus;

  @ApiPropertyOptional({ enum: SEVERITIES })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.toUpperCase() : value,
  )
  @IsIn(SEVERITIES)
  severity?: Severity;

  @ApiPropertyOptional({
    enum: SEVERITIES,
    description: 'Minimum severity: this one and the more severe ones',
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.toUpperCase() : value,
  )
  @IsIn(SEVERITIES)
  minSeverity?: Severity;

  @ApiPropertyOptional({
    description: 'true: only those with a fixed version (there is a patch)',
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === 'true' ? true : value === 'false' ? false : value,
  )
  @IsBoolean()
  fixable?: boolean;

  @ApiPropertyOptional({
    description:
      'true: without those of unused images (no active container uses them; low priority)',
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === 'true' ? true : value === 'false' ? false : value,
  )
  @IsBoolean()
  inUse?: boolean;

  @ApiPropertyOptional({
    enum: ['public', 'any'],
    description:
      'public: only those of assets that serve or pass through a public name; any: exposed in any way (port outside loopback, published container or public name)',
  })
  @IsOptional()
  @IsIn(['public', 'any'])
  exposure?: 'public' | 'any';

  @ApiPropertyOptional({
    enum: PRIORITY_BANDS,
    description: 'Minimum priority: this band and the higher ones',
  })
  @IsOptional()
  @IsIn(PRIORITY_BANDS)
  minPriority?: PriorityBand;

  @ApiPropertyOptional({ description: 'true: only CVEs in the CISA KEV catalog' })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === 'true' ? true : value === 'false' ? false : value,
  )
  @IsBoolean()
  kev?: boolean;

  @ApiPropertyOptional({ minimum: 0, maximum: 1, description: 'Minimum EPSS (0–1)' })
  @IsOptional()
  @Type(() => Number)
  @IsNumber()
  @Min(0)
  @Max(1)
  minEpss?: number;

  @ApiPropertyOptional({
    description:
      'true: also the noise (kernel not in use, no fix planned), which is left out of the global lists by default. In /assets/:id/vulnerabilities the noise is shown unless includeNoise=false',
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === 'true' ? true : value === 'false' ? false : value,
  )
  @IsBoolean()
  includeNoise?: boolean;

  @ApiPropertyOptional({
    enum: HIDDEN_REASONS,
    description: 'Only what the main view hides for this reason',
  })
  @IsOptional()
  @IsIn(HIDDEN_REASONS)
  hidden?: HiddenReason;

  @ApiPropertyOptional({
    enum: ['priority', 'severity'],
    description: 'Order: by priority (default) or by severity',
  })
  @IsOptional()
  @IsIn(['priority', 'severity'])
  sort?: 'priority' | 'severity';

  @ApiPropertyOptional({
    description:
      'true: also those of assets with scanning disabled by their policy (left out of the global lists by default)',
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === 'true' ? true : value === 'false' ? false : value,
  )
  @IsBoolean()
  includeScanDisabled?: boolean;

  @ApiPropertyOptional({
    format: 'uuid',
    description:
      'Only those of assets of the project (inherited included; images, through those using them)',
  })
  @IsOptional()
  @IsUUID()
  projectId?: string;

  @ApiPropertyOptional({
    description: 'Exact CVE, GHSA… (case-insensitive)',
    example: 'CVE-2024-6387',
  })
  @IsOptional()
  @Matches(/^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/)
  vulnerabilityId?: string;

  @ApiPropertyOptional({
    description:
      'Search with the filter syntax: free text (CVE starting with it or package containing it) and the keys `cve:`, `package:`, `severity:` and, on the affected asset, `tag:`, `name:`, `type:`, `status:`, `role:`, `project:` and `ip:`; what is not understood is ignored',
    example: 'krb5 tag:prod -status:retired',
    maxLength: SEARCH_QUERY_INPUT_MAX,
  })
  @IsOptional()
  @IsString()
  @MaxLength(SEARCH_QUERY_INPUT_MAX)
  q?: string;

  @ApiPropertyOptional({
    format: 'date-time',
    description: 'Only those open since this date (appeared or reopened later)',
  })
  @IsOptional()
  @IsISO8601({ strict: true })
  openedSince?: string;
}

export class ScanQueryDto {
  @ApiPropertyOptional({
    description:
      'Re-analyze even if the image is already scanned, or re-evaluate the SBOM of a server even if it has not changed',
    default: false,
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    value === 'true' ? true : value === 'false' ? false : value,
  )
  @IsBoolean()
  force?: boolean;
}

export class FindingDto implements Finding {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({
    format: 'uuid',
    description:
      'Asset where it was detected: the image (`image` asset) for containers',
  })
  assetId: string;

  @ApiProperty({ example: 'CVE-2024-6387' })
  vulnerabilityId: string;

  @ApiProperty()
  packageName: string;

  @ApiProperty()
  installedVersion: string;

  @ApiProperty({ type: String, nullable: true })
  fixedVersion: string | null;

  @ApiProperty({ enum: SEVERITIES })
  severity: Severity;

  @ApiProperty({ type: String, nullable: true })
  title: string | null;

  @ApiProperty({ type: String, nullable: true })
  fixStatus: string | null;

  @ApiProperty({ type: String, nullable: true })
  pkgPath: string | null;

  @ApiProperty({ type: String, nullable: true })
  primaryUrl: string | null;

  @ApiProperty({ enum: FINDING_STATUSES })
  status: FindingStatus;

  @ApiProperty({ format: 'date-time' })
  firstSeenAt: string;

  @ApiProperty({ format: 'date-time' })
  lastSeenAt: string;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  fixedAt: string | null;

  @ApiProperty({ type: Number, nullable: true, description: 'Trivy CVSS (NVD first)' })
  cvss: number | null;

  @ApiProperty({
    type: PriorityInfoDto,
    nullable: true,
    description: 'Priority with context (null until the worker computes it)',
  })
  priority: PriorityInfoDto | null;

  @ApiProperty(NOISE_REASON_PROPERTY)
  noiseReason: NoiseReason | null;

  @ApiProperty(ACCEPTANCE_PROPERTY)
  acceptance: FindingAcceptanceDto | null;
}

export class AffectedAssetDto implements AffectedAsset {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty()
  name: string;

  @ApiProperty({ enum: ASSET_TYPES })
  type: AssetType;

  @ApiProperty({ enum: ASSET_STATUSES })
  status: AssetStatus;

  @ApiProperty({
    type: String,
    format: 'uuid',
    nullable: true,
    description: '`contains` parent (Docker host of a container)',
  })
  parentId: string | null;
}

export class FindingSearchResultDto
  extends FindingDto
  implements FindingSearchResult
{
  @ApiProperty({
    type: AffectedAssetDto,
    description: 'Asset where it was detected (the image, for containers)',
  })
  owner: AffectedAssetDto;

  @ApiProperty({
    type: [AffectedAssetDto],
    description:
      'Affected assets: the asset itself or, if it is an image, the containers using it',
  })
  affected: AffectedAssetDto[];
}

export class ContainerImageSummaryDto implements ContainerImageSummary {
  @ApiProperty({ format: 'uuid', description: 'Asset `image`' })
  assetId: string;

  @ApiProperty({ example: 'sha256:…' })
  imageId: string;

  @ApiProperty({ type: [String] })
  repoDigests: string[];

  @ApiProperty({ type: [String] })
  repoTags: string[];

  @ApiProperty({ type: String, nullable: true, example: 'linux/amd64' })
  platform: string | null;

  @ApiProperty({ enum: IMAGE_SCAN_STATUSES })
  scanStatus: ImageScanStatus;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Reason for `skipped` (not scanned) or `failed`',
  })
  scanReason: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  scannedAt: string | null;

  @ApiProperty({ type: String, enum: ['docker_save'], nullable: true })
  scanSource: ImageScanSource | null;

  @ApiProperty({ type: String, nullable: true })
  trivyVersion: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  dbUpdatedAt: string | null;

  @ApiProperty({ type: Number, nullable: true })
  vulnerabilityCount: number | null;
}

export class FindingPageDto implements Page<Finding> {
  @ApiProperty({ type: [FindingDto] })
  items: FindingDto[];

  @ApiProperty()
  total: number;
}

export class FindingSearchPageDto implements Page<FindingSearchResult> {
  @ApiProperty({ type: [FindingSearchResultDto] })
  items: FindingSearchResultDto[];

  @ApiProperty()
  total: number;
}

export class AssetFindingsPageDto
  extends FindingPageDto
  implements AssetFindingsPage
{
  @ApiProperty({
    type: ContainerImageSummaryDto,
    nullable: true,
    description: 'Image (of the container or itself) and its scan status',
  })
  image: ContainerImageSummaryDto | null;

  @ApiProperty({
    type: SbomSummaryDto,
    nullable: true,
    description: 'SBOM they come from (the image one, for a container)',
  })
  sbom: SbomSummaryDto | null;
}

export class VulnerablePackageDto implements VulnerablePackage {
  @ApiProperty({ format: 'uuid' })
  findingId: string;

  @ApiProperty()
  packageName: string;

  @ApiProperty()
  installedVersion: string;

  @ApiProperty({ type: String, nullable: true })
  fixedVersion: string | null;

  @ApiProperty({ type: String, nullable: true })
  pkgPath: string | null;

  @ApiProperty({ enum: FINDING_STATUSES })
  status: FindingStatus;

  @ApiProperty({ type: Number, nullable: true })
  priority: number | null;

  @ApiProperty(NOISE_REASON_PROPERTY)
  noiseReason: NoiseReason | null;

  @ApiPropertyOptional(ACCEPTANCE_PROPERTY)
  acceptance?: FindingAcceptanceDto | null;
}

export class VulnerabilityGroupDto implements VulnerabilityGroup {
  @ApiProperty({ example: 'CVE-2024-37371' })
  vulnerabilityId: string;

  @ApiProperty({
    enum: SEVERITIES,
    description: 'The most severe of its findings',
  })
  severity: Severity;

  @ApiProperty({ type: String, nullable: true })
  title: string | null;

  @ApiProperty({ type: String, nullable: true })
  primaryUrl: string | null;

  @ApiProperty({ description: 'Some package has a fixed version' })
  fixable: boolean;

  @ApiProperty({ type: [VulnerablePackageDto] })
  packages: VulnerablePackageDto[];

  @ApiProperty({
    type: PriorityInfoDto,
    nullable: true,
    description: 'That of its highest-priority finding, with its reasons',
  })
  priority: PriorityInfoDto | null;

  @ApiProperty({
    ...NOISE_REASON_PROPERTY,
    description: 'All its findings are noise: the reason',
  })
  noiseReason: NoiseReason | null;

  @ApiProperty({ description: 'In the CISA KEV catalog' })
  kev: boolean;

  @ApiProperty({ type: Number, nullable: true, description: 'EPSS (0–1)' })
  epss: number | null;

  @ApiProperty({ type: Number, nullable: true })
  cvss: number | null;
}

export class PublicExposureDto implements PublicExposure {
  @ApiProperty({ description: 'Public DNS records whose path reaches it or goes through it' })
  publicDomains: number;

  @ApiProperty({ type: String, nullable: true, example: 'app.example.com' })
  sample: string | null;
}

export class AssetVulnerabilitiesPageDto implements AssetVulnerabilitiesPage {
  @ApiProperty({ type: [VulnerabilityGroupDto] })
  items: VulnerabilityGroupDto[];

  @ApiProperty({ description: 'Number of distinct vulnerabilities' })
  total: number;

  @ApiProperty({
    type: ContainerImageSummaryDto,
    nullable: true,
    description: 'Image (of the container or itself) and its scan status',
  })
  image: ContainerImageSummaryDto | null;

  @ApiProperty({
    type: SbomSummaryDto,
    nullable: true,
    description: 'SBOM they come from (the image one, for a container)',
  })
  sbom: SbomSummaryDto | null;

  @ApiProperty({
    type: PublicExposureDto,
    nullable: true,
    required: false,
    description: 'The asset serves or passes through public names',
  })
  exposure?: PublicExposureDto | null;

  @ApiProperty({
    ...HIDDEN_PROPERTY,
    required: false,
    description:
      'With includeNoise=false: findings left out as noise (kernel not in use, no fix planned), by reason',
  })
  hidden?: HiddenCountsDto | null;
}

export class ScanAssetResponseDto implements ScanAssetResponse {
  @ApiProperty({ type: [EnqueueJobResponseDto] })
  jobs: EnqueueJobResponseDto[];
}

export class VulnerabilitySummaryDto implements VulnerabilitySummary {
  @ApiProperty({ example: 'CVE-2024-37371' })
  vulnerabilityId: string;

  @ApiProperty({
    enum: SEVERITIES,
    description: 'The most severe of its findings',
  })
  severity: Severity;

  @ApiProperty({ type: String, nullable: true })
  title: string | null;

  @ApiProperty({ type: String, nullable: true })
  primaryUrl: string | null;

  @ApiProperty({ description: 'Some package has a fixed version' })
  fixable: boolean;

  @ApiProperty({ type: [String], description: 'Affected packages' })
  packageNames: string[];

  @ApiProperty({ description: 'Images with the CVE' })
  images: number;

  @ApiProperty({
    description: 'Non-retired containers using those images',
  })
  containers: number;

  @ApiProperty({ description: 'Other assets with the CVE' })
  otherAssets: number;

  @ApiProperty({
    description:
      'Of the images, how many no active container uses (unused)',
  })
  unusedImages: number;

  @ApiProperty({
    type: PublicExposureDto,
    nullable: true,
    description:
      'Some affected asset serves or passes through a public name (one of the reasons for its priority)',
  })
  exposure: PublicExposureDto | null;

  @ApiProperty({
    type: PriorityInfoDto,
    nullable: true,
    description: 'That of its highest-priority finding, with its reasons',
  })
  priority: PriorityInfoDto | null;

  @ApiProperty({ description: 'In the CISA KEV catalog' })
  kev: boolean;

  @ApiProperty({ type: Number, nullable: true, description: 'EPSS (0–1)' })
  epss: number | null;

  @ApiProperty({ type: Number, nullable: true, description: 'The highest CVSS of its findings' })
  cvss: number | null;
}

export class VulnerabilitySummaryPageDto implements VulnerabilitiesPage {
  @ApiProperty({ type: [VulnerabilitySummaryDto] })
  items: VulnerabilitySummaryDto[];

  @ApiProperty({ description: 'Number of distinct vulnerabilities' })
  total: number;

  @ApiProperty(HIDDEN_PROPERTY)
  hidden: HiddenCountsDto | null;
}

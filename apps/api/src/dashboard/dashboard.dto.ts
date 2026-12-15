import { PriorityInfoDto } from '../findings/priority.dto.js';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsOptional, IsUUID } from 'class-validator';
import {
  ASSET_TYPES,
  type AssetType,
  type DashboardAttention,
  type DashboardQuery,
  type DashboardSummary,
  SEVERITIES,
  type DashboardVulnerability,
  type Severity,
} from '@infraward/shared-types';
import { AssetSummaryDto } from '../assets/assets.dto.js';
import { JobRunSummaryDto } from '../jobs/jobs.dto.js';

export class DashboardAttentionDto implements DashboardAttention {
  @ApiProperty()
  count: number;

  @ApiProperty({ type: [AssetSummaryDto], description: 'At most 5' })
  assets: AssetSummaryDto[];
}

export class DashboardVulnerabilityDto implements DashboardVulnerability {
  @ApiProperty({ example: 'CVE-2024-6387' })
  vulnerabilityId: string;

  @ApiProperty({ enum: SEVERITIES })
  severity: Severity;

  @ApiProperty({ type: PriorityInfoDto })
  priority: PriorityInfoDto;

  @ApiProperty()
  kev: boolean;

  @ApiProperty({ description: 'Affected assets (servers, CTs and images)' })
  assets: number;
}

export class DashboardVulnerabilitiesDto {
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

  @ApiProperty({ type: [DashboardVulnerabilityDto] })
  top: DashboardVulnerabilityDto[];
}

export class DashboardAttentionsDto {
  @ApiProperty({ type: DashboardAttentionDto })
  sudoersOutdated: DashboardAttentionDto;

  @ApiProperty({ type: DashboardAttentionDto })
  partialCollection: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description: 'Assets whose last run failed in the last 24 h',
  })
  failedJobs: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description: 'Servers whose machine-id already belongs to another asset',
  })
  duplicates: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'Cloned servers sharing their machine-id with others (it must be regenerated)',
  })
  clones: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'Certificates expired or expiring before the largest expiryWarningDays threshold',
  })
  certificatesExpiring: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'Domains expired or expiring (RDAP) before the largest expiryWarningDays threshold',
  })
  domainsExpiring: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'High-priority dangling DNS records (takeover or retired target) not marked as expected',
  })
  dnsDangling: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'DNS records to public IPs not in the inventory, not marked as expected (informational)',
  })
  dnsUnknown: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'Servers in CA mode that do not trust exactly the current CAs',
  })
  sshCaOutdated: DashboardAttentionDto;

  @ApiProperty({
    type: DashboardAttentionDto,
    description:
      'Servers whose sshd allows root or password login (sshd -T, sudoers v7)',
  })
  sshdPasswordLogin: DashboardAttentionDto;
}

export class DashboardSummaryDto implements DashboardSummary {
  @ApiProperty({
    type: 'object',
    properties: Object.fromEntries(
      ASSET_TYPES.map((t) => [t, { type: 'integer' }]),
    ),
    required: [...ASSET_TYPES],
    description: 'Non-retired assets by type',
  })
  assetsByType: Record<AssetType, number>;

  @ApiProperty()
  pendingEnrollment: number;

  @ApiProperty({
    type: DashboardVulnerabilitiesDto,
    description:
      'The priorities of the main Vulnerabilities view (without noise or unused images)',
  })
  vulnerabilities: DashboardVulnerabilitiesDto;

  @ApiProperty({ type: DashboardAttentionsDto })
  attention: DashboardAttentionsDto;

  @ApiProperty({
    type: Number,
    nullable: true,
    description:
      'Vault credentials with overdue rotation (null without the vault.manage permission)',
  })
  vaultRotationOverdue: number | null;

  @ApiProperty({
    type: [Number],
    description: 'Expiry warning thresholds (days, largest first)',
  })
  expiryWarningDays: number[];

  @ApiProperty({ description: 'Queued or running jobs' })
  runningJobs: number;

  @ApiProperty({ type: [JobRunSummaryDto] })
  recentActivity: JobRunSummaryDto[];
}

export class DashboardQueryDto implements DashboardQuery {
  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Only what belongs to the project (inherited included)',
  })
  @IsOptional()
  @IsUUID()
  projectId?: string;
}

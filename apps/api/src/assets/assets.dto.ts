import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_RELATION_TYPES,
  ASSET_STATUSES,
  ASSET_RUNTIME_STATES,
  ASSET_TYPES,
  SSH_AUTH_MODES,
  ADMIN_ACCESS_MODES,
  MANUAL_ASSET_RELATION_TYPES,
  MANUAL_ASSET_STATUSES,
  MANUAL_ASSET_TYPES,
  ASSET_NOTES_MAX,
  SEVERITIES,
  CONNECTION_SUGGESTION_SOURCES,
  type ConnectionSuggestion,
  type ConnectionSuggestionSource,
  type AdminAccess,
  type AdminAccessMode,
  type Asset,
  type AssetConnection,
  type AssetCredentials,
  type AssetFacts,
  type CredentialRevocation,
  type SshdRiskLevel,
  type AssetListQuery,
  type AssetRelation,
  type AssetRelationType,
  type AssetRelationWithPeer,
  type AssetRelations,
  type AssetStatus,
  type AssetSummary,
  type AssetTreeSummaryNode,
  type AssetType,
  type DnsCheckLevel,
  type SshAuthMode,
  type ManualAssetRelationType,
  type ManualAssetStatus,
  type ManualAssetType,
  type CreateAssetRelationRequest,
  type CreateAssetRequest,
  type DeleteAssetResponse,
  type DockerHostResources,
  type DockerResource,
  type Page,
  type AssetRuntimeState,
  type Severity,
  type Snapshot,
  type SnapshotSource,
  type SnapshotSummary,
  type UpdateAssetRequest,
  DNS_CHECK_LEVELS,
  SEARCH_QUERY_INPUT_MAX,
} from '@infraward/shared-types';
import { Transform, Type } from 'class-transformer';
import {
  ArrayMaxSize,
  IsBoolean,
  IsIn,
  IsInt,
  IsObject,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
} from 'class-validator';
import {
  EffectiveInventoryPolicyDto,
  SNAPSHOT_SOURCE_DOC,
  SnapshotChangeSummaryDto,
  SnapshotDiffDto,
} from '../inventory/inventory.dto.js';
import { LABEL, LABEL_MAX, LABELS_MAX } from './labels.js';

/** Query string → boolean; cualquier otro valor llega tal cual y lo rechaza @IsBoolean. */
export const toBoolean = ({ value }: { value: unknown }) =>
  value === 'true' ? true : value === 'false' ? false : value;

const FACTS_SCHEMA = {
  type: 'object',
  additionalProperties: true,
} as const;

// --- Peticiones ---

export class CreateAssetDto implements CreateAssetRequest {
  @ApiProperty({ enum: MANUAL_ASSET_TYPES })
  @IsIn(MANUAL_ASSET_TYPES)
  type: ManualAssetType;

  @ApiProperty({ maxLength: 255, example: 'pve01' })
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  name: string;

  @ApiPropertyOptional({
    enum: MANUAL_ASSET_STATUSES,
    default: 'pending_enrollment',
  })
  @IsOptional()
  @IsIn(MANUAL_ASSET_STATUSES)
  status?: ManualAssetStatus;

  @ApiPropertyOptional({ type: String, nullable: true, maxLength: 512 })
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  naturalKey?: string | null;

  @ApiPropertyOptional({ type: [String], example: ['proxmox-node'] })
  @IsOptional()
  @ArrayMaxSize(LABELS_MAX)
  @IsString({ each: true })
  @MaxLength(LABEL_MAX, { each: true })
  @Matches(LABEL, { each: true })
  roles?: string[];

  @ApiPropertyOptional({ type: [String], example: ['env:prod'] })
  @IsOptional()
  @ArrayMaxSize(LABELS_MAX)
  @IsString({ each: true })
  @MaxLength(LABEL_MAX, { each: true })
  @Matches(LABEL, { each: true })
  tags?: string[];

  @ApiPropertyOptional(FACTS_SCHEMA)
  @IsOptional()
  @IsObject()
  facts?: AssetFacts;
}

export class UpdateAssetDto implements UpdateAssetRequest {
  @ApiPropertyOptional({
    type: String,
    nullable: true,
    maxLength: 255,
    description:
      'Display name set by hand; null to go back to the discovered one (which is never edited)',
  })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  displayName?: string | null;

  @ApiPropertyOptional({
    type: String,
    nullable: true,
    maxLength: ASSET_NOTES_MAX,
    description: 'Markdown notes; null or empty to remove them',
  })
  @IsOptional()
  @IsString()
  @MaxLength(ASSET_NOTES_MAX)
  notes?: string | null;

  @ApiPropertyOptional({
    enum: MANUAL_ASSET_STATUSES,
    description: 'To retire, DELETE /assets/:id',
  })
  @IsOptional()
  @IsIn(MANUAL_ASSET_STATUSES)
  status?: ManualAssetStatus;

  @ApiPropertyOptional({
    type: String,
    nullable: true,
    maxLength: 512,
    description: 'null to remove it',
  })
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(512)
  naturalKey?: string | null;

  @ApiPropertyOptional({ type: [String] })
  @IsOptional()
  @ArrayMaxSize(LABELS_MAX)
  @IsString({ each: true })
  @MaxLength(LABEL_MAX, { each: true })
  @Matches(LABEL, { each: true })
  roles?: string[];

  @ApiPropertyOptional({ type: [String] })
  @IsOptional()
  @ArrayMaxSize(LABELS_MAX)
  @IsString({ each: true })
  @MaxLength(LABEL_MAX, { each: true })
  @Matches(LABEL, { each: true })
  tags?: string[];

  @ApiPropertyOptional({ ...FACTS_SCHEMA, description: 'Replaces the facts' })
  @IsOptional()
  @IsObject()
  facts?: AssetFacts;
}

export class PageQueryDto {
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

export class AssetListQueryDto extends PageQueryDto implements AssetListQuery {
  @ApiPropertyOptional({ enum: ASSET_TYPES })
  @IsOptional()
  @IsIn(ASSET_TYPES)
  type?: AssetType;

  @ApiPropertyOptional({ enum: ASSET_STATUSES })
  @IsOptional()
  @IsIn(ASSET_STATUSES)
  status?: AssetStatus;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(LABEL_MAX)
  tag?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsString()
  @MaxLength(LABEL_MAX)
  role?: string;

  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Only those of the project (inherited included)',
  })
  @IsOptional()
  @IsUUID()
  projectId?: string;

  @ApiPropertyOptional({
    description:
      'Display or discovered name containing it, case-insensitive',
  })
  @IsOptional()
  @IsString()
  @MaxLength(255)
  q?: string;

  @ApiPropertyOptional({
    description: 'JSON object the facts must contain (`@>`)',
    example: '{"os":{"family":"Debian"}}',
  })
  @IsOptional()
  @IsString()
  @MaxLength(4096)
  facts?: string;
}

export class TreeQueryDto {
  @ApiPropertyOptional({
    description:
      'Search with the filter syntax (`tag:prod name:web -status:retired ip:10.0.0.0/24`); what is not understood is ignored',
    maxLength: SEARCH_QUERY_INPUT_MAX,
  })
  @IsOptional()
  @IsString()
  @MaxLength(SEARCH_QUERY_INPUT_MAX)
  q?: string;

  @ApiPropertyOptional({
    default: false,
    description: 'Include retired assets (and what hangs from them)',
  })
  @IsOptional()
  @Transform(toBoolean)
  @IsBoolean()
  includeRetired?: boolean;
}

export class DeleteAssetQueryDto {
  @ApiPropertyOptional({
    default: false,
    description:
      'Physical deletion of the asset and its subtree (relations and snapshots). Admin only.',
  })
  @IsOptional()
  @Transform(toBoolean)
  @IsBoolean()
  purge?: boolean;
}

export class CreateAssetRelationDto implements CreateAssetRelationRequest {
  @ApiProperty({ format: 'uuid' })
  @IsUUID()
  parentId: string;

  @ApiProperty({ format: 'uuid' })
  @IsUUID()
  childId: string;

  @ApiProperty({ enum: MANUAL_ASSET_RELATION_TYPES })
  @IsIn(MANUAL_ASSET_RELATION_TYPES)
  type: ManualAssetRelationType;
}

// --- Respuestas ---

export class AssetConnectionDto implements AssetConnection {
  @ApiProperty({ example: '192.0.2.10' })
  host: string;

  @ApiProperty({ example: 22 })
  port: number;

  @ApiProperty({ example: 'inventory' })
  user: string;
}

export class ConnectionSuggestionDto implements ConnectionSuggestion {
  @ApiProperty({ example: '192.0.2.20' })
  host: string;

  @ApiProperty({ enum: CONNECTION_SUGGESTION_SOURCES })
  source: ConnectionSuggestionSource;

  @ApiProperty({ type: String, nullable: true, format: 'uuid' })
  sourceAssetId: string | null;

  @ApiProperty({ type: String, nullable: true })
  sourceAssetName: string | null;

  @ApiProperty({ format: 'date-time' })
  suggestedAt: string;
}

export class AdminAccessDto implements AdminAccess {
  @ApiProperty({ enum: ADMIN_ACCESS_MODES })
  mode: AdminAccessMode;

  @ApiProperty({ example: 'infraward-admin' })
  account: string;

  @ApiProperty({ example: 1 })
  version: number;

  @ApiProperty({ format: 'date-time' })
  enabledAt: string;
}

export class AssetCredentialsDto implements AssetCredentials {
  @ApiPropertyOptional({
    description: 'Reference to the SSH private key (never the value)',
    example: 'secret://local/assets/<id>/ssh#privateKey',
  })
  sshPrivateKey?: string;
}

export class AssetDto implements Asset {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: ASSET_TYPES })
  type: AssetType;

  @ApiProperty({
    description: 'Display name: displayName or, otherwise, the discovered one',
  })
  name: string;

  @ApiProperty({
    description:
      'Name set by the discoverer (or the manual enrollment); kept up to date by reconciliation',
  })
  discoveredName: string;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Name set by hand (null = the discovered one is shown)',
  })
  displayName: string | null;

  @ApiPropertyOptional({
    type: String,
    nullable: true,
    description: 'Markdown notes (only in GET /assets/:id)',
  })
  notes?: string | null;

  @ApiProperty({
    type: [String],
    format: 'uuid',
    description: 'Projects it belongs to, inherited included',
  })
  projects: string[];

  @ApiProperty({ enum: ASSET_STATUSES })
  status: AssetStatus;

  @ApiProperty({ type: String, nullable: true })
  naturalKey: string | null;

  @ApiProperty({ type: [String] })
  roles: string[];

  @ApiProperty({ type: [String] })
  tags: string[];

  @ApiProperty(FACTS_SCHEMA)
  facts: AssetFacts;

  @ApiProperty({ type: AssetConnectionDto, nullable: true })
  connection: AssetConnectionDto | null;

  @ApiProperty({
    type: AssetConnectionDto,
    nullable: true,
    description: 'Previous address, if it was changed by hand',
  })
  previousConnection: AssetConnectionDto | null;

  @ApiProperty({
    type: () => ConnectionSuggestionDto,
    nullable: true,
    description:
      'Suggested address (Proxmox or DNS) when the server stops responding; never applied automatically',
  })
  connectionSuggestion: ConnectionSuggestionDto | null;

  @ApiProperty({ type: AssetCredentialsDto })
  credentials: AssetCredentialsDto;

  @ApiProperty({
    enum: SSH_AUTH_MODES,
    description:
      'Static key or short-lived certificates from the SSH CA (DESIGN §6)',
  })
  sshAuth: SshAuthMode;

  @ApiProperty({ type: String, nullable: true, example: 'SHA256:…' })
  hostKeyFingerprint: string | null;

  @ApiProperty({
    type: AdminAccessDto,
    nullable: true,
    description:
      'Interactive administration access installed by the script (terminal); null if it does not have it',
  })
  adminAccess: AdminAccess | null;

  @ApiProperty({
    type: String,
    format: 'uuid',
    nullable: true,
    description:
      'Non-retired asset that already has this server machine-id; while set, the collection saves nothing',
  })
  duplicateOfId: string | null;

  @ApiPropertyOptional({
    type: () => AssetSummaryDto,
    nullable: true,
    description: 'Only in GET /assets/:id',
  })
  duplicateOf?: AssetSummaryDto | null;

  @ApiPropertyOptional({
    type: String,
    nullable: true,
    description:
      'Only in GET /assets/:id of a duplicate: pinned fingerprint of the original. If it differs from this one, merging them requires `assets.host_key` and typing the name of the original',
  })
  duplicateOfHostKey?: string | null;

  @ApiPropertyOptional({
    type: () => [AssetSummaryDto],
    description:
      'Only in GET /assets/:id: assets marked as duplicates of this one',
  })
  duplicates?: AssetSummaryDto[];

  @ApiProperty({ type: EffectiveInventoryPolicyDto })
  effectivePolicy: EffectiveInventoryPolicyDto;

  @ApiProperty({
    description:
      'Complete discoveries without seeing it (missing); at RECONCILE_RETIRE_AFTER it becomes retired',
  })
  missingRuns: number;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  missingSince: string | null;

  @ApiProperty({
    description:
      'Retired by reconciliation (not by hand): goes back to active if it reappears',
  })
  retiredAuto: boolean;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt: string;
}

export class AssetPageDto implements Page<Asset> {
  @ApiProperty({ type: [AssetDto] })
  items: AssetDto[];

  @ApiProperty()
  total: number;
}

export class AssetSummaryDto implements AssetSummary {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty()
  name: string;

  @ApiProperty({ enum: ASSET_TYPES })
  type: AssetType;

  @ApiProperty({ enum: ASSET_STATUSES })
  status: AssetStatus;
}

export class DockerResourceDto extends AssetSummaryDto implements DockerResource {
  @ApiProperty({
    type: 'integer',
    description:
      'Active containers using it (for images, on any host)',
  })
  containers: number;

  @ApiProperty({ description: 'false = unused (no active container)' })
  inUse: boolean;
}

export class DockerHostResourcesDto implements DockerHostResources {
  @ApiProperty({ type: [DockerResourceDto] })
  volumes: DockerResourceDto[];

  @ApiProperty({ type: [DockerResourceDto] })
  networks: DockerResourceDto[];

  @ApiProperty({
    type: [DockerResourceDto],
    description: 'Images of the host (stores), whether or not a container uses them',
  })
  images: DockerResourceDto[];
}

export class AssetTreeSummaryNodeDto
  extends AssetSummaryDto
  implements AssetTreeSummaryNode
{
  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Discovered name, only if renamed',
  })
  discoveredName: string | null;

  @ApiProperty({ type: [String] })
  roles: string[];

  @ApiProperty({ type: [String] })
  tags: string[];

  @ApiProperty({
    type: [String],
    format: 'uuid',
    description: 'Projects (inherited included)',
  })
  projects: string[];

  @ApiProperty({
    type: String,
    nullable: true,
    description:
      'Connection host (or IPv4) of a server, IPv4 of a CT/VM or published ports of a container',
    example: '8080→80/tcp',
  })
  address: string | null;

  @ApiProperty({
    type: [String],
    description:
      'IPs for the `ip:` search: connection host if it is an IP, default IPv4 and the IPs of its interfaces',
    example: ['10.0.0.12'],
  })
  ips: string[];

  @ApiProperty({
    enum: ASSET_RUNTIME_STATES,
    nullable: true,
    description:
      'Runtime state (Docker or Proxmox), separate from the inventory status',
  })
  runtimeState: AssetRuntimeState | null;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'State as given by the source (`exited`, `created`…)',
  })
  runtimeDetail: string | null;

  @ApiProperty({
    description:
      '`open` findings by severity (a container has those of its image), without those of a kernel that is not running',
    type: 'object',
    properties: Object.fromEntries(
      SEVERITIES.map((s) => [s, { type: 'integer' }]),
    ),
    required: [...SEVERITIES],
  })
  openFindings: Record<Severity, number>;

  @ApiProperty({
    description: '`open` CRITICAL and HIGH findings with a fixed version',
    type: 'object',
    properties: { CRITICAL: { type: 'integer' }, HIGH: { type: 'integer' } },
    required: ['CRITICAL', 'HIGH'],
  })
  fixableFindings: Record<'CRITICAL' | 'HIGH', number>;

  @ApiPropertyOptional({
    description:
      '`open` findings of a kernel that is not running (or of its headers and tools): they do not count in openFindings or fixableFindings',
    type: 'integer',
  })
  kernelNotRunningFindings?: number;

  @ApiProperty({
    description:
      'The last collection saw the sudoers below the version its roles need',
  })
  sudoersOutdated: boolean;

  @ApiProperty({
    type: 'integer',
    description: 'Partial collection warnings of the last collection',
  })
  collectionWarnings: number;

  @ApiProperty({
    type: String,
    format: 'uuid',
    nullable: true,
    description: 'Asset this one is a duplicate of (same machine-id)',
  })
  duplicateOf: string | null;

  @ApiProperty({
    description:
      'Shares its machine-id with other assets with different host keys (clone not regenerated)',
  })
  machineIdClone: boolean;

  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    description:
      'Certificates: end of validity (notAfter); domains: registration expiry (RDAP); null for the rest',
  })
  expiresAt: string | null;

  @ApiProperty({
    enum: DNS_CHECK_LEVELS,
    nullable: true,
    description:
      'DNS records: dangling warning not marked as expected (high: takeover or retired target; info: unknown public IP)',
  })
  dnsWarning: DnsCheckLevel | null;

  @ApiProperty({
    description:
      'CA mode and the server does not trust exactly the current CAs: the script must be run again',
  })
  sshCaOutdated: boolean;

  @ApiProperty({
    enum: ['root-password', 'root', 'password'],
    nullable: true,
    description:
      'sshd allows root or password login (sshd -T, sudoers v7); null if not or without data',
  })
  sshdRisk: SshdRiskLevel | null;

  @ApiProperty({
    description:
      'Scanning disabled by its policy: its findings do not count in openFindings/fixableFindings',
  })
  scanDisabled: boolean;

  @ApiProperty({ type: () => [AssetTreeSummaryNodeDto] })
  children: AssetTreeSummaryNodeDto[];
}

export class CredentialRevocationDto implements CredentialRevocation {
  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty({
    description: 'Whether the key was deleted from the secrets provider',
  })
  secretRemoved: boolean;

  @ApiProperty({
    description: 'Command to remove InfraWard access from the server',
  })
  command: string;
}

export class DeleteAssetResponseDto implements DeleteAssetResponse {
  @ApiProperty({ enum: ['retired', 'purged'] })
  mode: 'retired' | 'purged';

  @ApiProperty({ type: [String], format: 'uuid' })
  affectedIds: string[];

  @ApiProperty({ type: [CredentialRevocationDto] })
  revocations: CredentialRevocationDto[];
}

export class AssetRelationDto implements AssetRelation {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ format: 'uuid' })
  parentId: string;

  @ApiProperty({ format: 'uuid' })
  childId: string;

  @ApiProperty({ enum: ASSET_RELATION_TYPES })
  type: AssetRelationType;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;
}

export class AssetRelationWithPeerDto
  extends AssetRelationDto
  implements AssetRelationWithPeer
{
  @ApiProperty({
    type: AssetSummaryDto,
    description: 'The other end of the relation',
  })
  peer: AssetSummaryDto;
}

export class AssetRelationsDto implements AssetRelations {
  @ApiProperty({ type: [AssetRelationWithPeerDto] })
  outgoing: AssetRelationWithPeerDto[];

  @ApiProperty({ type: [AssetRelationWithPeerDto] })
  incoming: AssetRelationWithPeerDto[];
}

export class SnapshotSummaryDto implements SnapshotSummary {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty({ format: 'date-time' })
  collectedAt: string;

  @ApiProperty({ type: [String] })
  roles: string[];

  @ApiProperty({ type: String, nullable: true })
  jobId: string | null;

  @ApiProperty(SNAPSHOT_SOURCE_DOC)
  source: SnapshotSource;

  @ApiProperty({
    type: String,
    format: 'uuid',
    nullable: true,
    description: 'Previous snapshot the diff was computed against',
  })
  previousId: string | null;

  @ApiProperty({
    type: [SnapshotChangeSummaryDto],
    nullable: true,
    description:
      'Changes by section compared to the previous one (null in the first one and in those before the diff)',
  })
  changeSummary: SnapshotChangeSummaryDto[] | null;
}

export class SnapshotDto extends SnapshotSummaryDto implements Snapshot {
  @ApiProperty(FACTS_SCHEMA)
  facts: AssetFacts;

  @ApiProperty({ type: SnapshotDiffDto, nullable: true })
  diff: SnapshotDiffDto | null;
}

export class SnapshotPageDto implements Page<SnapshotSummary> {
  @ApiProperty({ type: [SnapshotSummaryDto] })
  items: SnapshotSummaryDto[];

  @ApiProperty()
  total: number;
}

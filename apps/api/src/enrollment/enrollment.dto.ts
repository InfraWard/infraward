import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_STATUSES,
  ENROLLMENT_METHODS,
  ENROLLMENT_PHASES,
  JOB_NAMES,
  ENROLLMENT_PURPOSES,
  ENROLLMENT_STATUSES,
  HOST_KEY_TYPES,
  SSH_AUTH_MODES,
  ADMIN_ACCESS_REQUESTS,
  type AdminAccessRequest,
  type AssetStatus,
  type ConfirmManualEnrollmentRequest,
  type EnrollDoneRequest,
  type EnrollServerRequest,
  type EnrollServerResponse,
  type Enrollment,
  type EnrollmentJobProgress,
  type EnrollmentMethod,
  type EnrollmentPhase,
  type EnrollmentProgress,
  type EnrollmentPurpose,
  type EnrollmentStatus,
  type HostKeyFingerprint,
  type HostKeyType,
  type IssueEnrollmentTokenRequest,
  type IssuedEnrollment,
  type JobName,
  type JobState,
  type SshAuthMode,
} from '@infraward/shared-types';
import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsNotIn,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
  ValidateNested,
} from 'class-validator';
import { AssetDto } from '../assets/assets.dto.js';
import { LABEL, LABEL_MAX, LABELS_MAX } from '../assets/labels.js';
import { InventoryPolicyFieldsDto } from '../inventory/inventory.dto.js';
import { JOB_STATES } from '../jobs/jobs.dto.js';

/**
 * Hostname o IPv4 (letras, números, puntos y guiones; no empieza por guion, que `ssh` tomaría
 * como opción) o IPv6 sin corchetes.
 */
export const HOST = /^(?!-)[A-Za-z0-9.-]{1,253}$|^[0-9A-Fa-f:]{2,39}$/;

/** Nombre de usuario POSIX portable. */
export const SSH_USER = /^[a-z_][a-z0-9_-]{0,31}$/;

export const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;

// --- Peticiones ---

/** Proyectos que se pueden elegir en el alta. */
export const ENROLL_PROJECTS_MAX = 20;

export class EnrollServerDto implements EnrollServerRequest {
  @ApiProperty({ example: '192.0.2.10', description: 'IP or hostname' })
  @IsString()
  @Matches(HOST, { message: 'host must be an IP or a hostname' })
  host: string;

  @ApiPropertyOptional({ default: 22, minimum: 1, maximum: 65535 })
  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(65535)
  port?: number;

  @ApiPropertyOptional({ maxLength: 255, description: 'By default, the host' })
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(255)
  name?: string;

  @ApiPropertyOptional({
    default: false,
    description:
      'Adds `--install-sudo` to the commands (the script installs sudo if missing, e.g. on Proxmox) and runs them as root without sudo',
  })
  @IsOptional()
  @IsBoolean()
  installSudo?: boolean;

  @ApiPropertyOptional({
    enum: SSH_AUTH_MODES,
    description:
      'Worker access: short-lived certificates from the SSH CA (`ca_certificate`) or a static key. By default, `ca_certificate` if there is a provider with an SSH CA',
  })
  @IsOptional()
  @IsIn(SSH_AUTH_MODES)
  authMode?: SshAuthMode;

  @ApiPropertyOptional({
    enum: ['operator'],
    description:
      'Also installs interactive administration access (`infraward-admin` account with sudo; CA mode only; requires `users.manage` and recent reauthentication). Not by default',
  })
  @IsOptional()
  @IsIn(['operator'])
  adminAccess?: 'operator';

  @ApiPropertyOptional({
    type: [String],
    maxItems: LABELS_MAX,
    description: 'Server tags, from enrollment',
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(LABELS_MAX)
  @IsString({ each: true })
  @MaxLength(LABEL_MAX, { each: true })
  @Matches(LABEL, { each: true })
  tags?: string[];

  @ApiPropertyOptional({
    type: [String],
    format: 'uuid',
    maxItems: ENROLL_PROJECTS_MAX,
    description: 'Projects it joins (requires `projects.write`)',
  })
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(ENROLL_PROJECTS_MAX)
  @IsUUID('all', { each: true })
  projectIds?: string[];

  @ApiPropertyOptional({
    type: InventoryPolicyFieldsDto,
    description:
      'Own policy rule (requires `policy.write`): applied before the first collection and scan',
  })
  @IsOptional()
  @ValidateNested()
  @Type(() => InventoryPolicyFieldsDto)
  policy?: InventoryPolicyFieldsDto;
}

export class IssueEnrollmentTokenDto implements IssueEnrollmentTokenRequest {
  @ApiPropertyOptional({ default: false, description: 'As in enrollment' })
  @IsOptional()
  @IsBoolean()
  installSudo?: boolean;

  @ApiPropertyOptional({
    enum: SSH_AUTH_MODES,
    description:
      '`ca_certificate` on an active server with a static key starts a migration to CA (`ca_migration`). By default, the current mode of the asset',
  })
  @IsOptional()
  @IsIn(SSH_AUTH_MODES)
  authMode?: SshAuthMode;

  @ApiPropertyOptional({
    enum: ADMIN_ACCESS_REQUESTS,
    description:
      'Interactive administration access (terminal): `operator` installs the `infraward-admin` account with sudo (CA mode only; requires `users.manage` and recent reauthentication) and `none` removes it. Untouched by default',
  })
  @IsOptional()
  @IsIn(ADMIN_ACCESS_REQUESTS)
  adminAccess?: AdminAccessRequest;
}

export class HostKeyFingerprintDto implements HostKeyFingerprint {
  @ApiProperty({ enum: HOST_KEY_TYPES })
  @IsIn(HOST_KEY_TYPES)
  type: HostKeyType;

  @ApiProperty({ example: 'SHA256:…' })
  @IsString()
  @Matches(FINGERPRINT)
  fingerprint: string;
}

export class ConfirmManualEnrollmentDto implements ConfirmManualEnrollmentRequest {
  @ApiProperty({
    example: 'inventory',
    description:
      'User whose account the key was added to. Never root: the whole design relies on a dedicated user with limited permissions.',
  })
  @IsString()
  @Matches(SSH_USER, { message: 'sshUser must be a valid POSIX user' })
  @IsNotIn(['root'], { message: 'sshUser cannot be root' })
  sshUser: string;

  @ApiPropertyOptional({
    type: [HostKeyFingerprintDto],
    description:
      'Fingerprints of the host keys printed by the embedded script. With them, the worker only accepts one of those keys; without them, TOFU.',
  })
  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(10)
  @ValidateNested({ each: true })
  @Type(() => HostKeyFingerprintDto)
  hostKeys?: HostKeyFingerprintDto[];
}

export class EnrollDoneDto implements EnrollDoneRequest {
  @ApiProperty({ type: [HostKeyFingerprintDto] })
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(10)
  @ValidateNested({ each: true })
  @Type(() => HostKeyFingerprintDto)
  hostKeys: HostKeyFingerprintDto[];
}

// --- Respuestas ---

export class EnrollmentDto implements Enrollment {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty({ enum: ENROLLMENT_METHODS })
  method: EnrollmentMethod;

  @ApiProperty({ enum: ENROLLMENT_PURPOSES })
  purpose: EnrollmentPurpose;

  @ApiProperty({
    enum: SSH_AUTH_MODES,
    description: 'Access mode the script installs',
  })
  authMode: SshAuthMode;

  @ApiProperty({
    enum: ADMIN_ACCESS_REQUESTS,
    nullable: true,
    description:
      'Administration access the script asks for (`operator` installs it, `none` removes it, null leaves it untouched)',
  })
  adminAccess: AdminAccessRequest | null;

  @ApiProperty({ enum: ENROLLMENT_STATUSES })
  status: EnrollmentStatus;

  @ApiProperty({ description: '`pending` with the token expired' })
  expired: boolean;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  expiresAt: string | null;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Installed public key (not secret); null in CA mode',
  })
  publicKey: string | null;

  @ApiProperty()
  sshUser: string;

  @ApiProperty({ type: [HostKeyFingerprintDto] })
  reportedHostKeys: HostKeyFingerprintDto[];

  @ApiProperty({ type: Number, nullable: true })
  sudoersVersion: number | null;

  @ApiProperty({ type: String, nullable: true })
  error: string | null;

  @ApiProperty({ type: String, nullable: true })
  jobId: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  confirmedAt: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  verifiedAt: string | null;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;
}

export class IssuedEnrollmentDto
  extends EnrollmentDto
  implements IssuedEnrollment
{
  @ApiProperty({
    description: 'Enrollment command (it carries the token: only shown now)',
    example: 'curl -fsSL https://infraward.example/enroll/<token> | sudo bash',
  })
  command: string;

  @ApiProperty({
    description:
      'Servers without access to the API (VPN, NAT): embedded script, no token; prints the host key fingerprints to paste them in the confirmation',
  })
  embeddedCommand: string;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Manual alternative (static key only)',
  })
  manualCommand: string | null;
}

export class EnrollServerResponseDto implements EnrollServerResponse {
  @ApiProperty({ type: AssetDto })
  asset: AssetDto;

  @ApiProperty({ type: IssuedEnrollmentDto })
  enrollment: IssuedEnrollmentDto;
}

export class EnrollmentJobProgressDto implements EnrollmentJobProgress {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: Object.values(JOB_NAMES) })
  name: JobName;

  @ApiProperty({
    type: String,
    format: 'uuid',
    nullable: true,
    description: 'Asset it works on (null in `image.scan`)',
  })
  assetId: string | null;

  @ApiProperty({ enum: JOB_STATES })
  state: JobState;

  @ApiProperty({ minimum: 0, maximum: 100 })
  progress: number;

  @ApiProperty({ type: String, nullable: true })
  message: string | null;

  @ApiProperty({ type: String, nullable: true })
  failedReason: string | null;
}

export class EnrollmentProgressDto implements EnrollmentProgress {
  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty()
  assetName: string;

  @ApiProperty({ enum: ASSET_STATUSES })
  assetStatus: AssetStatus;

  @ApiProperty({ enum: ENROLLMENT_PHASES })
  phase: EnrollmentPhase;

  @ApiProperty({ type: EnrollmentDto })
  enrollment: EnrollmentDto;

  @ApiProperty({ type: [EnrollmentJobProgressDto] })
  jobs: EnrollmentJobProgressDto[];

  @ApiProperty()
  truncated: boolean;

  @ApiProperty({ format: 'date-time' })
  at: string;
}

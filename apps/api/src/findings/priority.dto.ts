import { ApiProperty } from '@nestjs/swagger';
import {
  HIDDEN_REASONS,
  INTEL_SOURCES,
  JOB_RUN_STATES,
  NOISE_REASONS,
  PRIORITY_BANDS,
  type EpssScore,
  type HiddenReason,
  type IntelFeedStatus,
  type IntelSource,
  type IntelStatus,
  type JobRunState,
  type KevEntry,
  type PriorityBand,
  type PriorityInfo,
  type PriorityReason,
  type TrivyDbStatus,
  type VulnerabilityEnrichment,
} from '@infraward/shared-types';

/** Prioridad 0–100 con su banda y sus motivos (DESIGN §9). */
export class PriorityInfoDto implements PriorityInfo {
  @ApiProperty({ minimum: 0, maximum: 100 })
  score: number;

  @ApiProperty({ enum: PRIORITY_BANDS })
  band: PriorityBand;

  @ApiProperty({
    type: 'array',
    items: { type: 'object', additionalProperties: true },
    description:
      'Reasons by weight: `{ code, …data }` (`kev`, `epss`, `port`, `public`, `service`, `container`, `fix`, `no_fix`, `cvss`, `severity`, `unused_image`, `no_process_data` and the noise ones `kernel_other`, `kernel_aux`, `kernel_guest`, `no_fix_planned`). The client sets the text (`priorityReasonText`).',
  })
  reasons: PriorityReason[];
}

export const NOISE_REASON_PROPERTY = {
  enum: NOISE_REASONS,
  nullable: true,
  description: 'Why it is left out of the main view (null if it is not noise)',
} as const;

export class HiddenCountsDto implements Partial<Record<HiddenReason, number>> {
  @ApiProperty({ required: false })
  scan_disabled?: number;

  @ApiProperty({ required: false })
  unused_image?: number;

  @ApiProperty({ required: false })
  kernel_not_running?: number;

  @ApiProperty({ required: false })
  no_fix_planned?: number;

  @ApiProperty({ required: false })
  low_priority?: number;
}

export const HIDDEN_PROPERTY = {
  type: HiddenCountsDto,
  nullable: true,
  description: `Findings the filter leaves out, by the first reason hiding them (${HIDDEN_REASONS.join(', ')}); null if it hides nothing`,
} as const;

export class KevEntryDto implements KevEntry {
  @ApiProperty({ type: String, format: 'date', nullable: true })
  added: string | null;

  @ApiProperty({
    type: String,
    format: 'date',
    nullable: true,
    description: 'CISA due date',
  })
  due: string | null;

  @ApiProperty({ description: 'Used in ransomware campaigns' })
  ransomware: boolean;

  @ApiProperty({ type: String, nullable: true })
  name: string | null;
}

export class EpssScoreDto implements EpssScore {
  @ApiProperty({
    minimum: 0,
    maximum: 1,
    description: 'Probability of exploitation in 30 days',
  })
  score: number;

  @ApiProperty({ type: Number, minimum: 0, maximum: 1, nullable: true })
  percentile: number | null;
}

export class VulnerabilityEnrichmentDto implements VulnerabilityEnrichment {
  @ApiProperty({
    type: KevEntryDto,
    nullable: true,
    description: 'null if not in KEV',
  })
  kev: KevEntry | null;

  @ApiProperty({
    type: EpssScoreDto,
    nullable: true,
    description: 'null without a score',
  })
  epss: EpssScore | null;
}

export class IntelFeedStatusDto implements IntelFeedStatus {
  @ApiProperty({ enum: INTEL_SOURCES })
  source: IntelSource;

  @ApiProperty({ description: 'false if its URL is empty on the worker' })
  enabled: boolean;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  fetchedAt: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  checkedAt: string | null;

  @ApiProperty({ type: String, nullable: true })
  version: string | null;

  @ApiProperty({ type: Number, nullable: true })
  recordCount: number | null;

  @ApiProperty({ type: String, nullable: true })
  lastError: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  lastErrorAt: string | null;

  @ApiProperty()
  stale: boolean;
}

class TrivyDbRunDto {
  @ApiProperty({ format: 'uuid' })
  jobId: string;

  @ApiProperty({ enum: JOB_RUN_STATES })
  state: JobRunState;

  @ApiProperty({ type: String, nullable: true })
  message: string | null;

  @ApiProperty({ type: String, nullable: true })
  error: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  finishedAt: string | null;
}

export class TrivyDbStatusDto implements TrivyDbStatus {
  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    description: 'Date of the most recent Trivy database some SBOM was evaluated with',
  })
  dbUpdatedAt: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  evaluatedAt: string | null;

  @ApiProperty()
  sboms: number;

  @ApiProperty({
    type: TrivyDbRunDto,
    nullable: true,
    description: 'Last re-evaluation of all SBOMs',
  })
  lastRun: TrivyDbStatus['lastRun'];

  @ApiProperty({ description: 'Database older than TRIVY_STALE_DAYS days or none at all' })
  stale: boolean;
}

export class IntelStatusDto implements IntelStatus {
  @ApiProperty({ type: [IntelFeedStatusDto] })
  feeds: IntelFeedStatus[];

  @ApiProperty({ type: TrivyDbStatusDto })
  trivy: TrivyDbStatus;
}

export type { NoiseReason } from '@infraward/shared-types';

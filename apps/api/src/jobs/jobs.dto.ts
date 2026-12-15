import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ASSET_TYPES,
  JOB_LOG_KINDS,
  JOB_LOG_LEVELS,
  JOB_NAMES,
  JOB_RUN_ORIGINS,
  JOB_RUN_STATE_FILTERS,
  JOB_RUN_STATES,
  QUEUE_NAMES,
  type AssetType,
  type EnqueueJobResponse,
  type JobLogEntry,
  type JobLogKind,
  type JobLogLevel,
  type JobRunListQuery,
  type JobRunLog,
  type JobRunLogAttempt,
  type JobRunOrigin,
  type JobRunParent,
  type JobRunState,
  type JobRunStateFilter,
  type JobRunSummary,
  type Page,
  type JobName,
  type JobProgressEvent,
  type QueueName,
  type WorkerReplica,
  type JobState,
  type JobStatus,
  type PingJobData,
  type PingJobResult,
} from '@infraward/shared-types';
import {
  IsIn,
  IsInt,
  IsOptional,
  IsUUID,
  IsString,
  Max,
  MaxLength,
  Min,
} from 'class-validator';
import { PageQueryDto } from '../assets/assets.dto.js';

export const JOB_STATES: JobState[] = [
  'waiting',
  'active',
  'delayed',
  'prioritized',
  'waiting-children',
  'completed',
  'failed',
  'unknown',
];

export class PingJobDto implements Partial<PingJobData> {
  @ApiPropertyOptional({ minimum: 1, maximum: 20, default: 5 })
  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(20)
  steps?: number;

  @ApiPropertyOptional({ minimum: 0, maximum: 5000, default: 200 })
  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(5000)
  stepDelayMs?: number;

  @ApiPropertyOptional({ maxLength: 200 })
  @IsOptional()
  @IsString()
  @MaxLength(200)
  message?: string;
}

export class EnqueueJobResponseDto implements EnqueueJobResponse {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: Object.values(JOB_NAMES), example: 'ping' })
  name: JobName;

  @ApiProperty({ enum: Object.values(QUEUE_NAMES), example: 'system' })
  queue: QueueName;
}

export class JobProgressEventDto implements JobProgressEvent {
  @ApiProperty({ minimum: 0, maximum: 100 })
  progress: number;

  @ApiProperty()
  message: string;

  @ApiProperty({ format: 'date-time' })
  at: string;
}

export class PingJobResultDto implements PingJobResult {
  @ApiProperty({ enum: [true] })
  pong: true;

  @ApiPropertyOptional()
  message?: string;

  @ApiProperty()
  steps: number;

  @ApiProperty({ format: 'date-time' })
  processedAt: string;
}

export class JobStatusDto implements JobStatus<'ping'> {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ example: 'ping' })
  name: 'ping';

  @ApiProperty({ example: 'system' })
  queue: 'system';

  @ApiProperty({ enum: JOB_STATES })
  state: JobState;

  @ApiProperty({ minimum: 0, maximum: 100 })
  progress: number;

  @ApiProperty({ type: [JobProgressEventDto] })
  events: JobProgressEventDto[];

  @ApiPropertyOptional({ type: PingJobResultDto })
  result?: PingJobResultDto;

  @ApiPropertyOptional()
  failedReason?: string;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;

  @ApiPropertyOptional({ format: 'date-time' })
  finishedAt?: string;
}

export class JobRunListQueryDto
  extends PageQueryDto
  implements JobRunListQuery
{
  @ApiPropertyOptional({
    format: 'uuid',
    description: 'Of the asset and, if it is a container, also of its image',
  })
  @IsOptional()
  @IsUUID()
  assetId?: string;

  @ApiPropertyOptional({
    enum: JOB_RUN_STATE_FILTERS,
    description: '`running`: queued or running',
  })
  @IsOptional()
  @IsIn(JOB_RUN_STATE_FILTERS)
  state?: JobRunStateFilter;

  @ApiPropertyOptional({ enum: Object.values(JOB_NAMES) })
  @IsOptional()
  @IsIn(Object.values(JOB_NAMES))
  name?: JobName;

  @ApiPropertyOptional({
    format: 'uuid',
    description:
      'Those launched by a bulk operation (or chained by another job)',
  })
  @IsOptional()
  @IsUUID()
  parentJobId?: string;

  @ApiPropertyOptional({
    enum: JOB_RUN_ORIGINS,
    description:
      'Where it comes from: `bulk` (bulk operation), `chain` (chained by another task), `manual` (API request), `schedule` (periodic check) or `enrollment` (enrollment)',
  })
  @IsOptional()
  @IsIn(JOB_RUN_ORIGINS)
  origin?: JobRunOrigin;
}

class JobRunChildrenDto {
  @ApiProperty()
  total: number;

  @ApiProperty({ description: 'Queued or running' })
  running: number;

  @ApiProperty()
  failed: number;
}

class JobRunParentDto implements JobRunParent {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: Object.values(JOB_NAMES) })
  name: JobName;

  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  assetId: string | null;

  @ApiProperty({ type: String, nullable: true })
  assetName: string | null;

  @ApiProperty({ enum: ASSET_TYPES, nullable: true })
  assetType: AssetType | null;

  @ApiProperty({ enum: JOB_RUN_STATES })
  state: JobRunState;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'In a batch, its summary (action, assets and who launched it)',
  })
  message: string | null;
}

export class JobRunSummaryDto implements JobRunSummary {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ enum: Object.values(JOB_NAMES) })
  name: JobName;

  @ApiProperty({ enum: Object.values(QUEUE_NAMES) })
  queue: QueueName;

  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  assetId: string | null;

  @ApiProperty({ type: String, nullable: true })
  assetName: string | null;

  @ApiProperty({ enum: ASSET_TYPES, nullable: true })
  assetType: AssetType | null;

  @ApiProperty({ enum: JOB_RUN_STATES })
  state: JobRunState;

  @ApiProperty({ minimum: 0, maximum: 100 })
  progress: number;

  @ApiProperty({ type: String, nullable: true })
  message: string | null;

  @ApiProperty({ type: String, nullable: true })
  error: string | null;

  @ApiProperty({ type: String, format: 'uuid', nullable: true })
  parentJobId: string | null;

  @ApiProperty({
    type: JobRunParentDto,
    nullable: true,
    description: 'The batch or job that queued it, if still in the history',
  })
  parent: JobRunParentDto | null;

  @ApiProperty({
    enum: JOB_RUN_ORIGINS,
    nullable: true,
    description: 'Where it comes from; null in old runs',
  })
  origin: JobRunOrigin | null;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Worker replica running it or that ran it last',
  })
  worker: string | null;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  startedAt: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  finishedAt: string | null;

  @ApiProperty({ type: Number, nullable: true })
  durationMs: number | null;

  @ApiPropertyOptional({
    type: JobRunChildrenDto,
    description: 'Jobs that hung from this one (batch or chain)',
  })
  children?: JobRunChildrenDto;

  @ApiPropertyOptional({
    description: 'Has a saved log (`GET /jobs/runs/:id/log`)',
  })
  hasLog?: boolean;
}

export class JobRunPageDto implements Page<JobRunSummary> {
  @ApiProperty({ type: [JobRunSummaryDto] })
  items: JobRunSummaryDto[];

  @ApiProperty()
  total: number;
}

/** Filtros de las ejecuciones de un asset (`GET /assets/:id/runs`). */
export class AssetRunListQueryDto extends PageQueryDto {
  @ApiPropertyOptional({
    enum: JOB_RUN_STATE_FILTERS,
    description: '`running`: queued or running',
  })
  @IsOptional()
  @IsIn(JOB_RUN_STATE_FILTERS)
  state?: JobRunStateFilter;

  @ApiPropertyOptional({ enum: Object.values(JOB_NAMES) })
  @IsOptional()
  @IsIn(Object.values(JOB_NAMES))
  name?: JobName;
}

export class JobLogEntryDto implements JobLogEntry {
  @ApiProperty({ format: 'date-time' })
  at: string;

  @ApiProperty({ enum: JOB_LOG_LEVELS })
  level: JobLogLevel;

  @ApiProperty({
    enum: JOB_LOG_KINDS,
    description:
      'Job step, command launched by the worker, line of its output or result',
  })
  kind: JobLogKind;

  @ApiProperty({ description: 'No secrets: the worker redacts them when saving' })
  message: string;

  @ApiPropertyOptional({ description: 'Command duration (ms)' })
  durationMs?: number;

  @ApiPropertyOptional({ type: Number, nullable: true })
  exitCode?: number | null;

  @ApiPropertyOptional({ minimum: 0, maximum: 100 })
  progress?: number;
}

export class JobRunLogAttemptDto implements JobRunLogAttempt {
  @ApiProperty()
  attempt: number;

  @ApiProperty({ type: String, nullable: true })
  worker: string | null;

  @ApiProperty({ format: 'date-time' })
  startedAt: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt: string;

  @ApiProperty({ description: 'The size limit was reached' })
  truncated: boolean;

  @ApiProperty({ description: 'Lines dropped by the limit' })
  dropped: number;

  @ApiProperty()
  bytes: number;

  @ApiProperty({ type: [JobLogEntryDto] })
  entries: JobLogEntryDto[];
}

export class JobRunLogDto implements JobRunLog {
  @ApiProperty({ type: JobRunSummaryDto })
  run: JobRunSummaryDto;

  @ApiProperty({
    type: [JobRunLogAttemptDto],
    description: 'One block per attempt, from first to last; empty if it expired',
  })
  attempts: JobRunLogAttemptDto[];
}

export class WorkerReplicaDto implements WorkerReplica {
  @ApiProperty({ example: 'worker-1' })
  name: string;

  @ApiProperty({ enum: Object.values(QUEUE_NAMES), isArray: true })
  queues: QueueName[];

  @ApiProperty({ description: 'Machine (hostname) it runs on' })
  host: string;

  @ApiProperty({ description: 'Seconds since it started' })
  uptimeSeconds: number;

  @ApiProperty({
    description:
      'It is the leader: schedules the periodic jobs, records Activity and recovers orphans',
  })
  leader: boolean;
}

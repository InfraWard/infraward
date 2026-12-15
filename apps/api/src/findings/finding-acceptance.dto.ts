import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  BULK_VULNERABILITIES_MAX,
  FINDING_ACCEPT_MAX,
  FINDING_ACCEPT_REASON_MAX,
  FINDING_ACCEPT_REASON_MIN,
  VULNERABILITY_ID_PATTERN,
  type AcceptFindingsRequest,
  type FindingAcceptance,
  type FindingAcceptanceResult,
  type ReopenFindingsRequest,
} from '@infraward/shared-types';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsISO8601,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
  MinLength,
  ValidateIf,
} from 'class-validator';

export class FindingAcceptanceDto implements FindingAcceptance {
  @ApiProperty({ type: String, nullable: true, description: 'Email of whoever accepted it' })
  by: string | null;

  @ApiProperty({ format: 'date-time' })
  at: string;

  @ApiProperty()
  reason: string;

  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    description: 'When reached, it goes back to open; null: never expires',
  })
  expiresAt: string | null;
}

export const ACCEPTANCE_PROPERTY = {
  type: FindingAcceptanceDto,
  nullable: true,
  description: 'Last risk acceptance (in force if status = accepted)',
} as const;

export class ReopenFindingsDto implements ReopenFindingsRequest {
  @ApiPropertyOptional({
    type: [String],
    format: 'uuid',
    maxItems: FINDING_ACCEPT_MAX,
    description: 'The findings (not combined with vulnerabilityIds)',
  })
  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(FINDING_ACCEPT_MAX)
  @IsUUID('all', { each: true })
  findingIds?: string[];

  @ApiPropertyOptional({
    type: [String],
    maxItems: BULK_VULNERABILITIES_MAX,
    description: 'All the findings of these CVEs (of non-retired assets that scan)',
  })
  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(BULK_VULNERABILITIES_MAX)
  @IsString({ each: true })
  @Matches(VULNERABILITY_ID_PATTERN, { each: true })
  vulnerabilityIds?: string[];

  @ApiPropertyOptional({
    format: 'uuid',
    description: 'With vulnerabilityIds: only those of assets of this project',
  })
  @IsOptional()
  @IsUUID()
  projectId?: string;
}

export class AcceptFindingsDto
  extends ReopenFindingsDto
  implements AcceptFindingsRequest
{
  @ApiProperty({
    minLength: FINDING_ACCEPT_REASON_MIN,
    maxLength: FINDING_ACCEPT_REASON_MAX,
    description: 'Why it is accepted (kept in the asset page and the audit)',
  })
  @IsString()
  @MinLength(FINDING_ACCEPT_REASON_MIN)
  @MaxLength(FINDING_ACCEPT_REASON_MAX)
  reason: string;

  @ApiPropertyOptional({
    type: String,
    format: 'date-time',
    nullable: true,
    description: 'Expiry (future, at most a year away); without it, it never expires',
  })
  @IsOptional()
  @ValidateIf((_, v) => v !== null)
  @IsISO8601({ strict: true })
  expiresAt?: string | null;
}

export class FindingAcceptanceResultDto implements FindingAcceptanceResult {
  @ApiProperty({ description: 'Findings that changed status' })
  updated: number;

  @ApiProperty({ description: 'Distinct CVEs of those findings' })
  vulnerabilities: number;
}

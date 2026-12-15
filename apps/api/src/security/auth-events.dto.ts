import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  AUTH_EVENT_KINDS,
  AUTH_FAIL_BURST_MAX,
  AUTH_FAIL_WINDOW_MAX,
  type AuthAlertSettings,
  type AuthEvent,
  type AuthEventKind,
  type AuthEventPage,
  type AuthEventQuery,
  type AuthKeyFingerprint,
  type AuthKnownSource,
  type AuthOverview,
} from '@infraward/shared-types';
import { Type } from 'class-transformer';
import { IsBoolean, IsIn, IsInt, IsOptional, Max, Min } from 'class-validator';

export class AuthEventQueryDto implements AuthEventQuery {
  @ApiPropertyOptional({ enum: AUTH_EVENT_KINDS })
  @IsOptional()
  @IsIn(AUTH_EVENT_KINDS)
  kind?: AuthEventKind;

  @ApiPropertyOptional({ minimum: 1, maximum: 500, default: 100 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(500)
  limit?: number;

  @ApiPropertyOptional({ minimum: 0, default: 0 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(0)
  offset?: number;
}

export class AuthEventDto implements AuthEvent {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty({ format: 'uuid' })
  assetId: string;

  @ApiProperty({ format: 'date-time' })
  at: string;

  @ApiProperty({ enum: AUTH_EVENT_KINDS })
  kind: AuthEventKind;

  @ApiProperty({ type: String, nullable: true })
  user: string | null;

  @ApiProperty({ type: String, nullable: true })
  sourceIp: string | null;

  @ApiProperty({ type: String, nullable: true, description: 'SSH method or, for su, the target user' })
  method: string | null;
}

export class AuthEventPageDto implements AuthEventPage {
  @ApiProperty({ type: [AuthEventDto] })
  items: AuthEventDto[];

  @ApiProperty()
  total: number;
}

export class AuthKnownSourceDto implements AuthKnownSource {
  @ApiProperty({ example: '203.0.113.0/24' })
  network: string;

  @ApiProperty({ type: [String] })
  users: string[];

  @ApiProperty({ format: 'date-time' })
  firstSeen: string;

  @ApiProperty({ format: 'date-time' })
  lastSeen: string;
}

export class AuthKeyDto implements AuthKeyFingerprint {
  @ApiProperty()
  user: string;

  @ApiProperty({ example: 'SHA256:…' })
  fingerprint: string;

  @ApiProperty({ format: 'date-time' })
  firstSeen: string;
}

export class AuthOverviewDto implements AuthOverview {
  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  readAt: string | null;

  @ApiProperty({ type: [AuthKnownSourceDto] })
  sources: AuthKnownSourceDto[];

  @ApiProperty({ type: [AuthKeyDto] })
  keys: AuthKeyDto[];
}

export class AuthAlertSettingsDto implements AuthAlertSettings {
  @ApiProperty({ minimum: 1, maximum: AUTH_FAIL_BURST_MAX })
  @IsInt()
  @Min(1)
  @Max(AUTH_FAIL_BURST_MAX)
  failBurst: number;

  @ApiProperty({ minimum: 1, maximum: AUTH_FAIL_WINDOW_MAX })
  @IsInt()
  @Min(1)
  @Max(AUTH_FAIL_WINDOW_MAX)
  failWindowMinutes: number;

  @ApiProperty()
  @IsBoolean()
  rootLogin: boolean;

  @ApiProperty()
  @IsBoolean()
  newSource: boolean;

  @ApiProperty()
  @IsBoolean()
  sudo: boolean;

  @ApiProperty()
  @IsBoolean()
  keys: boolean;
}

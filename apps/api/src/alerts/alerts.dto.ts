import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  ALERT_ASSET_IDS_MAX,
  ALERT_ASSET_QUERY_MAX,
  ALERT_CHANNEL_NAME_MAX,
  ALERT_CHANNEL_TYPES,
  ALERT_EMAIL_RECIPIENTS_MAX,
  ALERT_WEBHOOK_SECRET_MAX,
  ALERT_WEBHOOK_SECRET_MIN,
  ALERT_WEBHOOK_URL_MAX,
  NOTIFICATION_KINDS,
  type AlertChannel,
  type AlertChannelType,
  type AlertsStatus,
  type AlertTestResult,
  type AssetSummary,
  type CreateAlertChannelRequest,
  type NotificationKind,
  type UpdateAlertChannelRequest,
} from '@infraward/shared-types';
import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsBoolean,
  IsEmail,
  IsIn,
  IsOptional,
  IsUUID,
  IsString,
  MaxLength,
  MinLength,
  ValidateIf,
} from 'class-validator';

export class AlertChannelDto implements AlertChannel {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty()
  name: string;

  @ApiProperty({ enum: ALERT_CHANNEL_TYPES })
  type: AlertChannelType;

  @ApiProperty()
  enabled: boolean;

  @ApiProperty({ enum: NOTIFICATION_KINDS, isArray: true, nullable: true, description: 'null = all' })
  kinds: NotificationKind[] | null;

  @ApiProperty({ description: 'Also those only admins see' })
  includeAdminOnly: boolean;

  @ApiProperty({
    type: [String],
    format: 'uuid',
    nullable: true,
    description:
      'Picked assets (each with what it contains), including those that no longer exist. With assetQuery, both must match; with neither, all assets',
  })
  assetIds: string[] | null;

  @ApiProperty({
    type: 'array',
    items: {
      type: 'object',
      properties: {
        id: { type: 'string', format: 'uuid' },
        name: { type: 'string' },
        type: { type: 'string' },
        status: { type: 'string' },
      },
    },
    description: 'The picked assets that still exist',
  })
  assets: AssetSummary[];

  @ApiProperty({
    type: [String],
    format: 'uuid',
    description: 'The picked assets that no longer exist (they match nothing)',
  })
  missingAssetIds: string[];

  @ApiProperty({
    description:
      'None of the picked assets exists any more: the channel receives nothing until it is edited (it does not fall back to everything)',
  })
  assetScopeOrphaned: boolean;

  @ApiProperty({
    type: String,
    nullable: true,
    description: 'Asset filter with the inventory search syntax (tag:prod type:server…)',
  })
  assetQuery: string | null;

  @ApiProperty({ type: String, nullable: true, description: 'Webhook: only the host (the URL is secret)' })
  host: string | null;

  @ApiProperty({ type: [String], nullable: true })
  recipients: string[] | null;

  @ApiProperty({ description: 'Has a signing secret (never returned)' })
  hasSecret: boolean;

  @ApiProperty({ type: String, nullable: true })
  secretProvider: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  lastSuccessAt: string | null;

  @ApiProperty({ type: String, format: 'date-time', nullable: true })
  lastErrorAt: string | null;

  @ApiProperty({ type: String, nullable: true })
  lastError: string | null;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;

  @ApiProperty({ format: 'date-time' })
  updatedAt: string;
}

class AlertChannelFieldsDto {
  @ApiPropertyOptional({ enum: NOTIFICATION_KINDS, isArray: true, nullable: true })
  @IsOptional()
  @ValidateIf((_, v) => v !== null)
  @IsArray()
  @ArrayMinSize(1)
  @IsIn(NOTIFICATION_KINDS, { each: true })
  kinds?: NotificationKind[] | null;

  @ApiPropertyOptional()
  @IsOptional()
  @IsBoolean()
  includeAdminOnly?: boolean;

  @ApiPropertyOptional({
    type: [String],
    format: 'uuid',
    nullable: true,
    maxItems: ALERT_ASSET_IDS_MAX,
    description:
      'Specific assets (and what they contain); null or [] = none picked. When editing, the ids the channel already had can be kept even if they no longer exist',
  })
  @IsOptional()
  @ValidateIf((_, v) => v !== null)
  @IsArray()
  @ArrayMaxSize(ALERT_ASSET_IDS_MAX)
  @IsUUID('all', { each: true })
  assetIds?: string[] | null;

  @ApiPropertyOptional({
    type: String,
    nullable: true,
    maxLength: ALERT_ASSET_QUERY_MAX,
    description:
      'Asset filter with the inventory search syntax (tag:prod type:server -status:retired); null or empty = no filter',
  })
  @IsOptional()
  @ValidateIf((_, v) => v !== null)
  @IsString()
  @MaxLength(ALERT_ASSET_QUERY_MAX)
  assetQuery?: string | null;

  @ApiPropertyOptional()
  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @ApiPropertyOptional({
    maxLength: ALERT_WEBHOOK_URL_MAX,
    description: 'Webhook: the URL (https); stored in the secrets manager',
    writeOnly: true,
  })
  @IsOptional()
  @IsString()
  @MaxLength(ALERT_WEBHOOK_URL_MAX)
  url?: string;

  @ApiPropertyOptional({ type: [String], maxItems: ALERT_EMAIL_RECIPIENTS_MAX })
  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(ALERT_EMAIL_RECIPIENTS_MAX)
  @IsEmail({}, { each: true })
  recipients?: string[];
}

export class CreateAlertChannelDto
  extends AlertChannelFieldsDto
  implements CreateAlertChannelRequest
{
  @ApiProperty({ maxLength: ALERT_CHANNEL_NAME_MAX })
  @IsString()
  @MinLength(1)
  @MaxLength(ALERT_CHANNEL_NAME_MAX)
  name: string;

  @ApiProperty({ enum: ALERT_CHANNEL_TYPES })
  @IsIn(ALERT_CHANNEL_TYPES)
  type: AlertChannelType;

  @ApiPropertyOptional({
    minLength: ALERT_WEBHOOK_SECRET_MIN,
    maxLength: ALERT_WEBHOOK_SECRET_MAX,
    description: 'Webhook: HMAC signing secret (stored in the secrets manager)',
    writeOnly: true,
  })
  @IsOptional()
  @IsString()
  @MinLength(ALERT_WEBHOOK_SECRET_MIN)
  @MaxLength(ALERT_WEBHOOK_SECRET_MAX)
  secret?: string;
}

export class UpdateAlertChannelDto
  extends AlertChannelFieldsDto
  implements UpdateAlertChannelRequest
{
  @ApiPropertyOptional({ maxLength: ALERT_CHANNEL_NAME_MAX })
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(ALERT_CHANNEL_NAME_MAX)
  name?: string;

  @ApiPropertyOptional({
    type: String,
    nullable: true,
    minLength: ALERT_WEBHOOK_SECRET_MIN,
    maxLength: ALERT_WEBHOOK_SECRET_MAX,
    description: 'New signing secret; null removes it',
    writeOnly: true,
  })
  @IsOptional()
  @ValidateIf((_, v) => v !== null)
  @IsString()
  @MinLength(ALERT_WEBHOOK_SECRET_MIN)
  @MaxLength(ALERT_WEBHOOK_SECRET_MAX)
  secret?: string | null;
}

export class AlertsStatusDto implements AlertsStatus {
  @ApiProperty({ type: Boolean, nullable: true, description: 'null: the worker has not reported it yet' })
  smtpConfigured: boolean | null;

  @ApiProperty({ type: Boolean, nullable: true })
  allowPrivate: boolean | null;

  @ApiProperty({ type: Boolean, nullable: true })
  allowHttp: boolean | null;
}

export class AlertTestResultDto implements AlertTestResult {
  @ApiProperty()
  ok: boolean;

  @ApiProperty({ type: String, nullable: true })
  error: string | null;
}

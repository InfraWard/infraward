import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  SENSITIVE_ACTIONS,
  type MfaCodeRequest,
  type MfaSetupResponse,
  type MfaStatus,
  type ReauthResponse,
  type RecoveryCodesResponse,
  type SensitiveAction,
} from '@infraward/shared-types';
import { IsIn, IsOptional, IsString, MaxLength, MinLength } from 'class-validator';

export class MfaCodeDto implements MfaCodeRequest {
  @ApiProperty({
    description: '6-digit TOTP code or recovery code (xxxx-xxxx-xxxx-xxxx)',
    example: '123456',
  })
  @IsString()
  @MinLength(6)
  @MaxLength(32)
  code: string;
}

export class ReauthDto extends MfaCodeDto {
  @ApiPropertyOptional({
    enum: Object.keys(SENSITIVE_ACTIONS),
    description: 'Action that asked for it (only for the audit)',
  })
  @IsOptional()
  @IsIn(Object.keys(SENSITIVE_ACTIONS))
  action?: SensitiveAction;
}

export class MfaSetupResponseDto implements MfaSetupResponse {
  @ApiProperty({ description: 'otpauth:// URI (what the QR carries); shown once' })
  otpauthUri: string;

  @ApiProperty({ description: 'Base32 secret to type it by hand; shown once' })
  secret: string;

  @ApiProperty({ description: 'PNG QR as a data: URL' })
  qrDataUrl: string;
}

export class RecoveryCodesResponseDto implements RecoveryCodesResponse {
  @ApiProperty({
    type: [String],
    description: 'Single-use codes; shown once (only their sha256 in the database)',
  })
  recoveryCodes: string[];
}

export class MfaStatusDto implements MfaStatus {
  @ApiProperty()
  enabled: boolean;

  @ApiProperty()
  recoveryCodesLeft: number;

  @ApiProperty({ description: 'Mandatory (local admin)' })
  required: boolean;
}

export class ReauthResponseDto implements ReauthResponse {
  @ApiProperty({ format: 'date-time' })
  reauthenticatedUntil: string;
}

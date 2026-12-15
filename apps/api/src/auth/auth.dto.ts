import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  PASSWORD_MAX_LENGTH,
  UI_LANGUAGES,
  USER_ORIGINS,
  type UiLanguage,
  USER_ROLES,
  type AuthProviders,
  type ChangeEmailRequest,
  type ChangePasswordRequest,
  type LoginRequest,
  type LogoutResponse,
  type UserOrigin,
  type SessionInfo,
  type UpdateProfileRequest,
  type UserProfile,
  type UserRole,
} from '@infraward/shared-types';
import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
} from 'class-validator';

export class LoginDto implements LoginRequest {
  @ApiProperty({ example: 'admin@example.com' })
  @IsEmail()
  @MaxLength(320)
  email: string;

  @ApiProperty({ format: 'password' })
  @IsString()
  @MinLength(1)
  @MaxLength(PASSWORD_MAX_LENGTH)
  password: string;
}

export class UserProfileDto implements UserProfile {
  @ApiProperty({ format: 'uuid' })
  id: string;

  @ApiProperty()
  email: string;

  @ApiProperty()
  name: string;

  @ApiProperty({ enum: USER_ROLES })
  role: UserRole;

  @ApiProperty({ enum: USER_ORIGINS })
  origin: UserOrigin;

  @ApiProperty({
    description: 'Linked to the OIDC provider (the provider decides the role)',
  })
  oidcLinked: boolean;

  @ApiProperty({ description: 'Has two-step verification (TOTP) enabled' })
  mfaEnabled: boolean;

  @ApiProperty({ enum: UI_LANGUAGES, nullable: true, description: 'Chosen language (null = the browser one)' })
  locale: UiLanguage | null;

  @ApiProperty({ format: 'date-time' })
  createdAt: string;
}

export class SessionInfoDto implements SessionInfo {
  @ApiProperty({ type: UserProfileDto })
  user: UserProfileDto;

  @ApiProperty({
    description:
      'CSRF token: goes in the X-CSRF-Token header of POST/PUT/PATCH/DELETE. The session goes in the httpOnly cookie',
  })
  csrfToken: string;

  @ApiProperty({ format: 'date-time' })
  expiresAt: string;

  @ApiProperty({
    description: 'Signed in with a temporary password: can only change it',
  })
  mustChangePassword: boolean;

  @ApiProperty({
    description:
      'Can change their own email (POST /auth/email); with OIDC configured an admin changes it',
  })
  canChangeEmail: boolean;

  @ApiProperty({
    description:
      'Intermediate login session: the TOTP or recovery code is missing (POST /auth/mfa/verify)',
  })
  mfaPending: boolean;

  @ApiProperty({
    description:
      'Local admin without TOTP: must set it up (POST /auth/mfa/setup and /auth/mfa/enable) before continuing',
  })
  mfaSetupRequired: boolean;

  @ApiProperty({
    enum: ['totp', 'oidc'],
    description: 'How they confirm their identity for a sensitive action',
  })
  reauthMethod: 'totp' | 'oidc';

  @ApiProperty({
    type: String,
    format: 'date-time',
    nullable: true,
    description: 'Until when the last reauthentication is valid',
  })
  reauthenticatedUntil: string | null;
}

export class UpdateProfileDto implements UpdateProfileRequest {
  @ApiPropertyOptional()
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsString()
  @MinLength(1)
  @MaxLength(120)
  name?: string;

  @ApiPropertyOptional({ enum: UI_LANGUAGES, nullable: true, description: 'null = the browser one' })
  @IsOptional()
  @IsIn([...UI_LANGUAGES, null])
  locale?: UiLanguage | null;
}

export class ChangeEmailDto implements ChangeEmailRequest {
  @ApiProperty({ example: 'ana@example.com' })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsEmail()
  @MaxLength(320)
  email: string;

  @ApiProperty({ format: 'password' })
  @IsString()
  @MinLength(1)
  @MaxLength(PASSWORD_MAX_LENGTH)
  currentPassword: string;
}

export class ChangePasswordDto implements ChangePasswordRequest {
  @ApiPropertyOptional({
    format: 'password',
    description: 'Mandatory except when changing a temporary password',
  })
  @IsOptional()
  @IsString()
  @MaxLength(PASSWORD_MAX_LENGTH)
  currentPassword: string;

  @ApiProperty({ format: 'password', minLength: 12 })
  @IsString()
  @MaxLength(PASSWORD_MAX_LENGTH)
  newPassword: string;
}

class OidcProviderDto {
  @ApiProperty({ example: 'Keycloak' })
  name: string;
}

export class AuthProvidersDto implements AuthProviders {
  @ApiProperty({
    description:
      'Password login for everyone (false: only the emergency admin)',
  })
  local: boolean;

  @ApiProperty({ type: OidcProviderDto, nullable: true })
  oidc: OidcProviderDto | null;
}

export class LogoutResponseDto implements LogoutResponse {
  @ApiProperty({
    type: String,
    nullable: true,
    description:
      'URL to also close the OIDC provider session (if the session came from it)',
  })
  providerLogoutUrl: string | null;
}

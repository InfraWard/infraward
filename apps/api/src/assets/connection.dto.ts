import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import type {
  ConnectionChangeResponse,
  MergeDuplicateRequest,
  MergeDuplicateResponse,
  UpdateConnectionRequest,
} from '@infraward/shared-types';
import {
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';
import { HOST } from '../enrollment/enrollment.dto.js';
import { AssetConnectionDto } from './assets.dto.js';

/** Host y puerto con las mismas reglas que el alta (`EnrollServerDto`). */
class AddressDto {
  @ApiPropertyOptional({ example: '192.0.2.20', description: 'IP or hostname' })
  @IsOptional()
  @IsString()
  @Matches(HOST, { message: 'host must be an IP or a hostname' })
  host?: string;

  @ApiPropertyOptional({ minimum: 1, maximum: 65535 })
  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(65535)
  port?: number;
}

export class UpdateConnectionDto
  extends AddressDto
  implements UpdateConnectionRequest {}

export class MergeDuplicateDto implements MergeDuplicateRequest {
  @ApiPropertyOptional({
    description:
      'The name of the original, typed to confirm. Only needed (and only with `assets.host_key`) if its pinned host key differs from that of the duplicate',
  })
  @IsOptional()
  @IsString()
  @MaxLength(255)
  confirmName?: string;
}

export class ConnectionChangeResponseDto implements ConnectionChangeResponse {
  @ApiProperty({ type: AssetConnectionDto })
  connection: AssetConnectionDto;

  @ApiProperty({ type: AssetConnectionDto, nullable: true })
  previous: AssetConnectionDto | null;

  @ApiProperty({ example: 'SHA256:…' })
  hostKeyFingerprint: string;

  @ApiProperty({ type: String, nullable: true })
  collectJobId: string | null;
}

export class MergeDuplicateResponseDto implements MergeDuplicateResponse {
  @ApiProperty({ format: 'uuid' })
  originalId: string;

  @ApiProperty({ format: 'uuid' })
  retiredId: string;

  @ApiProperty({ type: String, nullable: true })
  collectJobId: string | null;
}

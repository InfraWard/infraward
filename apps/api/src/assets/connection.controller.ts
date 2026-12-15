import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiCookieAuth,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import type {
  ConnectionChangeResponse,
  MergeDuplicateResponse,
} from '@infraward/shared-types';
import { AuditCtx, type AuditActor } from '../audit/audit-context.decorator.js';
import type { AuthenticatedUser } from '../auth/authenticated-user.js';
import { CurrentUser } from '../auth/current-user.decorator.js';
import { Can } from '../auth/permissions.decorator.js';
import { RecentAuth } from '../auth/recent-auth.decorator.js';
import {
  ConnectionChangeResponseDto,
  MergeDuplicateDto,
  MergeDuplicateResponseDto,
  UpdateConnectionDto,
} from './connection.dto.js';
import { ConnectionService } from './connection.service.js';

const uuid = new ParseUUIDPipe();

/** Dirección de un servidor y unión de duplicados (issue #9, DESIGN §8). */
@ApiTags('assets')
@ApiCookieAuth()
@ApiUnauthorizedResponse()
@Controller('assets')
export class ConnectionController {
  constructor(private readonly connections: ConnectionService) {}

  /**
   * Cambia la IP, el nombre DNS o el puerto. Antes, el worker lee las host keys de la dirección
   * nueva: si ninguna es la fijada, 409 (`host_key_mismatch` o `unreachable`) y no se guarda nada.
   */
  @Patch(':id/connection')
  @Can('assets.write')
  @RecentAuth('asset.connection_change')
  @ApiOkResponse({ type: ConnectionChangeResponseDto })
  @ApiBadRequestResponse({ description: 'Invalid or same address' })
  @ApiConflictResponse({
    description: 'The host key does not match, does not respond or the asset does not allow the change',
  })
  @ApiNotFoundResponse()
  @ApiForbiddenResponse({ description: 'Without the permission or without recent reauthentication' })
  change(
    @Param('id', uuid) id: string,
    @Body() body: UpdateConnectionDto,
    @AuditCtx() actor: AuditActor,
  ): Promise<ConnectionChangeResponse> {
    return this.connections.change(id, body, actor);
  }

  /**
   * En un duplicado: el original se queda con su conexión y acceso, y este se retira. Si sus host
   * keys fijadas son distintas (servidor reinstalado), el original adopta la del duplicado, que
   * leyó el script de alta en el servidor: solo con `assets.host_key` y escribiendo su nombre.
   */
  @Post(':id/merge-into-original')
  @HttpCode(HttpStatus.OK)
  @Can('assets.write')
  @RecentAuth('asset.merge_duplicate')
  @ApiOkResponse({ type: MergeDuplicateResponseDto })
  @ApiBadRequestResponse({
    description:
      'Different host keys and the typed name is not that of the original (`connection.merge_confirm_name_mismatch`)',
  })
  @ApiConflictResponse({ description: 'Not a duplicate or one of them is retired' })
  @ApiNotFoundResponse()
  @ApiForbiddenResponse({
    description:
      'Without the permission, without recent reauthentication or, with different host keys, without `assets.host_key` (`connection.host_key_change_forbidden`)',
  })
  merge(
    @Param('id', uuid) id: string,
    @Body() body: MergeDuplicateDto,
    @CurrentUser() user: AuthenticatedUser | undefined,
    @AuditCtx() actor: AuditActor,
  ): Promise<MergeDuplicateResponse> {
    return this.connections.mergeIntoOriginal(id, body, user?.role ?? null, actor);
  }
}

import { Body, Controller, Get, Param, ParseUUIDPipe, Put, Query } from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiCookieAuth,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import type { AuthAlertSettings, AuthEventPage, AuthOverview } from '@infraward/shared-types';
import { AuditCtx, type AuditActor } from '../audit/audit-context.decorator.js';
import { Can } from '../auth/permissions.decorator.js';
import {
  AuthAlertSettingsDto,
  AuthEventPageDto,
  AuthEventQueryDto,
  AuthOverviewDto,
} from './auth-events.dto.js';
import { AuthEventsService } from './auth-events.service.js';

const uuid = new ParseUUIDPipe();
const FORBIDDEN = { description: 'Without the permission its role requires' };

/**
 * Accesos a los servidores (issue #11, DESIGN §19). Usuarios e IPs son datos personales: leerlos
 * pide `assets.operate`, como los logs de las recolecciones.
 */
@ApiTags('security')
@ApiCookieAuth()
@ApiUnauthorizedResponse()
@Controller()
export class AuthEventsController {
  constructor(private readonly events: AuthEventsService) {}

  @Get('assets/:id/auth-events')
  @Can('assets.operate')
  @ApiOkResponse({ type: AuthEventPageDto })
  @ApiNotFoundResponse()
  @ApiForbiddenResponse(FORBIDDEN)
  list(@Param('id', uuid) id: string, @Query() query: AuthEventQueryDto): Promise<AuthEventPage> {
    return this.events.list(id, query);
  }

  /** Redes desde las que se ha entrado y huellas de authorized_keys. */
  @Get('assets/:id/auth-overview')
  @Can('assets.operate')
  @ApiOkResponse({ type: AuthOverviewDto })
  @ApiNotFoundResponse()
  @ApiForbiddenResponse(FORBIDDEN)
  overview(@Param('id', uuid) id: string): Promise<AuthOverview> {
    return this.events.overview(id);
  }

  @Get('settings/auth-alerts')
  @ApiOkResponse({ type: AuthAlertSettingsDto })
  settings(): Promise<AuthAlertSettings> {
    return this.events.settings();
  }

  @Put('settings/auth-alerts')
  @Can('policy.write')
  @ApiOkResponse({ type: AuthAlertSettingsDto })
  @ApiBadRequestResponse()
  @ApiForbiddenResponse(FORBIDDEN)
  setSettings(
    @Body() body: AuthAlertSettingsDto,
    @AuditCtx() actor: AuditActor,
  ): Promise<AuthAlertSettings> {
    return this.events.setSettings(body, actor);
  }
}

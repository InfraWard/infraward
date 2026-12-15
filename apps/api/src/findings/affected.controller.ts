import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Put,
  Query,
} from '@nestjs/common';
import {
  ApiAcceptedResponse,
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiCookieAuth,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { CVE_WATCH_ID, JOB_NAMES } from '@infraward/shared-types';
import type {
  AffectedSearchResult,
  EnqueueJobResponse,
  CveWatchFeedStatus,
  CveWatchSettings,
  EarlyWarning,
  EarlyWarningPage,
  RescanAffectedResponse,
} from '@infraward/shared-types';
import { AuditCtx, type AuditActor } from '../audit/audit-context.decorator.js';
import { AuditService } from '../audit/audit.service.js';
import { Can } from '../auth/permissions.decorator.js';
import {
  AffectedSearchQueryDto,
  AffectedSearchResultDto,
  CveWatchFeedStatusDto,
  CveWatchSettingsDto,
  EarlyWarningDto,
  EarlyWarningPageDto,
  EarlyWarningQueryDto,
  RescanAssetsDto,
} from './affected.dto.js';
import { AffectedSearchService } from './affected-search.service.js';
import { CveSearchService } from './cve-search.service.js';
import { RescanAffectedResponseDto } from './cve-search.dto.js';
import { EarlyWarningsService } from './early-warnings.service.js';
import { EnqueueJobResponseDto } from '../jobs/jobs.dto.js';
import { JobsService } from '../jobs/jobs.service.js';

const FORBIDDEN = { description: 'Without the permission its role requires' };

/**
 * «¿Estoy afectado?» y avisos tempranos (issue #5, DESIGN §9): respuestas sobre los SBOMs
 * guardados sin esperar a la BD de Trivy. Lo que dicen es posible, no confirmado.
 */
@ApiTags('vulnerabilities')
@ApiCookieAuth()
@ApiUnauthorizedResponse()
@Controller()
export class AffectedController {
  constructor(
    private readonly affected: AffectedSearchService,
    private readonly cves: CveSearchService,
    private readonly warnings: EarlyWarningsService,
    private readonly audit: AuditService,
    private readonly jobs: JobsService,
  ) {}

  /**
   * Assets con un paquete (o su paquete de origen) según sus SBOMs y, si se da un rango, si la
   * versión instalada cae en él con las reglas de su distro (dpkg, rpm, apk).
   */
  @Get('vulnerabilities/affected')
  @ApiOkResponse({ type: AffectedSearchResultDto })
  @ApiBadRequestResponse()
  search(@Query() query: AffectedSearchQueryDto): Promise<AffectedSearchResult> {
    return this.affected.search(query);
  }

  /** Re-escanea (con `force`) assets concretos, p. ej. los de una búsqueda. */
  @Post('vulnerabilities/affected/rescan')
  @Can('assets.operate')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiAcceptedResponse({ type: RescanAffectedResponseDto })
  @ApiForbiddenResponse(FORBIDDEN)
  async rescan(
    @Body() body: RescanAssetsDto,
    @AuditCtx() actor: AuditActor,
  ): Promise<RescanAffectedResponse> {
    const res = await this.cves.rescanAssets(body.assetIds);
    await this.audit.tryRecord(actor, 'vulnerabilities.rescan_requested', {
      details: { via: 'affected_search', jobs: res.jobs.length, skipped: res.skipped.length },
    });
    return res;
  }

  @Get('vulnerabilities/early-warnings')
  @ApiOkResponse({ type: EarlyWarningPageDto })
  earlyWarnings(@Query() query: EarlyWarningQueryDto): Promise<EarlyWarningPage> {
    return this.warnings.list(query);
  }

  /** Hasta dónde ha leído la vigilancia cada carpeta de OSV y su último error. */
  @Get('vulnerabilities/early-warnings/feeds')
  @ApiOkResponse({ type: [CveWatchFeedStatusDto] })
  feeds(): Promise<CveWatchFeedStatus[]> {
    return this.warnings.feeds();
  }

  /** Lanza ya una pasada de la vigilancia (deduplicada con la periódica). */
  @Post('vulnerabilities/early-warnings/check')
  @Can('assets.operate')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiAcceptedResponse({ type: EnqueueJobResponseDto })
  @ApiForbiddenResponse(FORBIDDEN)
  check(): Promise<EnqueueJobResponse> {
    return this.jobs.enqueue(
      JOB_NAMES.cveWatch,
      { reason: 'manual' },
      { deduplicationId: CVE_WATCH_ID },
    );
  }

  @Post('vulnerabilities/early-warnings/:id/dismiss')
  @Can('findings.accept')
  @HttpCode(HttpStatus.OK)
  @ApiOkResponse({ type: EarlyWarningDto })
  @ApiNotFoundResponse()
  @ApiConflictResponse({ description: 'It is already closed' })
  @ApiForbiddenResponse(FORBIDDEN)
  dismiss(
    @Param('id', new ParseUUIDPipe()) id: string,
    @AuditCtx() actor: AuditActor,
  ): Promise<EarlyWarning> {
    return this.warnings.dismiss(id, actor);
  }

  @Get('settings/cve-watch')
  @ApiOkResponse({ type: CveWatchSettingsDto })
  settings(): Promise<CveWatchSettings> {
    return this.warnings.settings();
  }

  @Put('settings/cve-watch')
  @Can('policy.write')
  @ApiOkResponse({ type: CveWatchSettingsDto })
  @ApiBadRequestResponse()
  @ApiForbiddenResponse(FORBIDDEN)
  setSettings(
    @Body() body: CveWatchSettingsDto,
    @AuditCtx() actor: AuditActor,
  ): Promise<CveWatchSettings> {
    return this.warnings.setSettings(body, actor);
  }
}

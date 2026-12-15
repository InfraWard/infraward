import {
  Controller,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
} from '@nestjs/common';
import {
  ApiAcceptedResponse,
  ApiCookieAuth,
  ApiConflictResponse,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import type { EnqueueJobResponse } from '@infraward/shared-types';
import { Can } from '../auth/permissions.decorator.js';
import { EnqueueJobResponseDto } from '../jobs/jobs.dto.js';
import { CollectionService } from './collection.service.js';

@ApiTags('assets')
@ApiCookieAuth()
@ApiUnauthorizedResponse()
@Controller('assets')
export class CollectionController {
  constructor(private readonly collection: CollectionService) {}

  /**
   * Recoge el asset con Ansible (facts, paquetes, servicios, puertos y roles) y guarda un
   * snapshot. Un servidor se recoge por SSH; un CT de Proxmox descubierto, desde su nodo con
   * `pct exec`. Si el asset tiene un rol con descubridor (`proxmox-node`), al terminar se encola
   * su descubrimiento. El progreso y el resultado se consultan con `GET /jobs/:id`.
   */
  @Post(':id/collect')
  @Can('assets.operate')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiForbiddenResponse({ description: 'Without the permission its role requires' })
  @ApiAcceptedResponse({ type: EnqueueJobResponseDto })
  @ApiNotFoundResponse()
  @ApiConflictResponse({
    description:
      'The asset is not enrolled or cannot be collected (no SSH connection, VM, stopped CT…)',
  })
  collect(@Param('id', ParseUUIDPipe) id: string): Promise<EnqueueJobResponse> {
    return this.collection.collect(id);
  }

  /**
   * Descubre los hijos del asset con el descubridor de su rol (Proxmox: CT y VMs con `pvesh`,
   * solo lectura) y los reconcilia con el inventario: crea los nuevos, actualiza los conocidos,
   * marca `missing` los que ya no existen y encola la recolección de los CT en marcha.
   */
  @Post(':id/discover')
  @Can('assets.operate')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiForbiddenResponse({ description: 'Without the permission its role requires' })
  @ApiAcceptedResponse({ type: EnqueueJobResponseDto })
  @ApiNotFoundResponse()
  @ApiConflictResponse({
    description:
      'The asset has no role with a discoverer or is not an active server with a connection',
  })
  discover(
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<EnqueueJobResponse> {
    return this.collection.discover(id);
  }
}

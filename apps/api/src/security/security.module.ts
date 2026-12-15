import { Module } from '@nestjs/common';
import { AuthEventsController } from './auth-events.controller.js';
import { AuthEventsService } from './auth-events.service.js';

/** Avisos de accesos (issue #11): consulta de los eventos y reglas. */
@Module({
  controllers: [AuthEventsController],
  providers: [AuthEventsService],
})
export class SecurityModule {}

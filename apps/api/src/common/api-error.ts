import {
  ArgumentsHost,
  Catch,
  HttpException,
  type ExceptionFilter,
} from '@nestjs/common';
import { interpolate } from '@infraward/shared-types';
import type { FastifyReply } from 'fastify';
import { STATUS_CODES } from 'node:http';

/** Parámetros de un error: texto o números, para que la web los ponga en su idioma. */
export type ApiErrorParams = Record<string, unknown>;

/**
 * Cuerpo de un error de la API (issue #6): un `code` estable que la web traduce
 * (`errors.<code>`) y el mensaje en inglés, de respaldo para clientes sin traducción.
 */
export interface ApiErrorBody {
  code: string;
  message: string;
  params?: Record<string, string | number>;
}

/** `throw new NotFoundException(apiError('asset.not_found', 'Asset not found'))`. */
export function apiError(code: string, message: string, params?: ApiErrorParams): ApiErrorBody {
  if (!params) return { code, message };
  const flat = Object.fromEntries(
    Object.entries(params).map(([k, v]) => [k, typeof v === 'number' ? v : String(v)]),
  );
  return { code, message: interpolate(message, flat), params: flat };
}

/**
 * Todos los errores HTTP salen con `statusCode`, `error` y `message` (y `code` si lo hay): Nest
 * no añade `statusCode` cuando la excepción lleva un objeto.
 */
@Catch(HttpException)
export class ApiExceptionFilter implements ExceptionFilter {
  catch(exception: HttpException, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();
    // Ya respondida (un stream o un SSE que falla a medias, o un guard que contestó él mismo):
    // volver a enviar daría FST_ERR_REP_ALREADY_SENT y taparía el error original.
    if (reply.sent || reply.raw.headersSent) return;
    const status = exception.getStatus();
    const response = exception.getResponse();
    const body =
      typeof response === 'string'
        ? { message: response }
        : (response as Record<string, unknown>);
    // JSON aunque la ruta fije otro tipo con @Header (el script de alta, las exportaciones).
    void reply.status(status).type('application/json; charset=utf-8').send({
      statusCode: status,
      error: STATUS_CODES[status] ?? 'Error',
      ...body,
    });
  }
}

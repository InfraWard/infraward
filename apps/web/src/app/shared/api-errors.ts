import { translate } from '@jsverse/transloco';
import { HttpErrorResponse } from '@angular/common/http';

/**
 * Mensaje de un error de la API o `fallback`. Con `code`, el texto de `errors.<code>` en el idioma
 * activo (con sus `params`); si no hay traducción, el `message` de la API (en inglés).
 */
export function apiErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof HttpErrorResponse) {
    if (err.status === 0) return translate('shared.apiErrors.no_se_puede_conectar');
    const body = err.error as { message?: unknown; code?: unknown; params?: unknown } | null;
    const code = typeof body?.code === 'string' ? body.code : null;
    // Un 403 con código (reautenticación, verificación en dos pasos…) trae su propio mensaje.
    if (err.status === 403 && !(code && typeof body?.message === 'string'))
      return translate('shared.apiErrors.hace_falta_el_rol');
    if (code) {
      const key = `errors.${code}`;
      const params = typeof body?.params === 'object' && body.params ? (body.params as Record<string, unknown>) : {};
      const text = translate(key, params);
      if (text && text !== key) return text;
    }
    const message = body?.message;
    if (typeof message === 'string' && message) return message;
    if (Array.isArray(message) && message.length > 0) return message.join('. ');
  }
  return fallback;
}

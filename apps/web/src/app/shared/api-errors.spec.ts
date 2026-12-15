import { HttpErrorResponse } from '@angular/common/http';
import { describe, expect, it } from 'vitest';
import { apiErrorMessage } from './api-errors';

const error = (status: number, body: unknown) => new HttpErrorResponse({ status, error: body });

describe('apiErrorMessage', () => {
  it('traduce el código con sus parámetros', () => {
    const err = error(400, {
      code: 'bulk.too_many',
      message: 'There are 900 assets: at most 500 per operation',
      params: { idsLength: 900, BULK_ASSETS_MAX: 500 },
    });
    expect(apiErrorMessage(err, 'x')).toBe('Son 900 assets: como mucho 500 por operación');
  });

  it('sin traducción para el código, el mensaje de la API', () => {
    const err = error(409, { code: 'something.new', message: 'Something new happened' });
    expect(apiErrorMessage(err, 'x')).toBe('Something new happened');
  });

  it('sin código: el mensaje, la lista de validación o el respaldo', () => {
    expect(apiErrorMessage(error(409, { message: 'Plain' }), 'x')).toBe('Plain');
    expect(apiErrorMessage(error(400, { message: ['a', 'b'] }), 'x')).toBe('a. b');
    expect(apiErrorMessage(error(500, null), 'x')).toBe('x');
  });

  it('un 403 con código se traduce; sin código, falta de rol', () => {
    const err = error(403, { code: 'session_required', message: 'Web session required' });
    expect(apiErrorMessage(err, 'x')).not.toBe('Web session required');
    expect(apiErrorMessage(error(403, { message: 'Forbidden' }), 'x')).not.toBe('Forbidden');
  });
});

import { API_TOKEN_READ_ONLY, SESSION_REQUIRED } from '@infraward/shared-types';
import { describe, expect, it } from 'vitest';
import { InfraWardApiError, InfraWardClient, segment } from './client.js';
import { clientWith, TOKEN } from './test/helpers.js';

describe('InfraWardClient', () => {
  it('hace un GET con el token bajo la ruta de la URL base', async () => {
    const { client, calls } = clientWith(() => ({ body: { ok: true } }));
    await expect(
      client.get('/assets', { limit: 5, q: 'web', type: undefined }),
    ).resolves.toEqual({
      ok: true,
    });
    expect(calls).toHaveLength(1);
    const [{ url, init }] = calls;
    expect(url.href).toBe(
      'https://infraward.example.com/api/assets?limit=5&q=web',
    );
    expect(init.method).toBe('GET');
    expect(init.redirect).toBe('error');
    expect((init.headers as Record<string, string>).Authorization).toBe(
      `Bearer ${TOKEN}`,
    );
  });

  it('repite los parámetros de lista y omite los vacíos', async () => {
    const { client, calls } = clientWith(() => ({ body: [] }));
    await client.get('/x', {
      kinds: ['domain', 'certificate'],
      a: '',
      b: null,
      c: false,
    });
    expect(calls[0].url.search).toBe('?kinds=domain&kinds=certificate&c=false');
  });

  it('funciona con la API en la raíz', async () => {
    const { client, calls } = clientWith(
      () => ({ body: {} }),
      'http://localhost:3000',
    );
    await client.get('/dashboard');
    expect(calls[0].url.href).toBe('http://localhost:3000/dashboard');
  });

  it('exige rutas absolutas y solo expone GET', () => {
    const { client } = clientWith();
    expect(() => client.url('assets')).toThrow(/must start/);
    const methods = Object.getOwnPropertyNames(
      InfraWardClient.prototype,
    ).filter((m) => m !== 'constructor');
    expect(methods.sort()).toEqual(['get', 'url']);
  });

  it('segment codifica ids y rechaza . y ..', () => {
    expect(segment('a/b?c')).toBe('a%2Fb%3Fc');
    expect(() => segment('..')).toThrow(InfraWardApiError);
  });

  it('explica un 401', async () => {
    const { client } = clientWith(() => ({
      status: 401,
      body: { message: 'Unauthorized' },
    }));
    await expect(client.get('/assets')).rejects.toMatchObject({
      status: 401,
      message: expect.stringMatching(/invalid, expired or revoked/),
    });
  });

  it.each([
    [SESSION_REQUIRED, /only available from the web session/],
    [API_TOKEN_READ_ONLY, /read-only/],
    ['otra_cosa', /does not have permission for GET \/audit/],
  ])('explica un 403 %s', async (code, message) => {
    const { client } = clientWith(() => ({
      status: 403,
      body: { code, message: 'Forbidden' },
    }));
    await expect(client.get('/audit')).rejects.toMatchObject({
      status: 403,
      code,
      message,
    });
  });

  it('explica 400, 404, 429 y 500 con el mensaje de la API', async () => {
    const cases: [number, unknown, RegExp][] = [
      [
        400,
        { message: ['limit must not be greater than 200'] },
        /Invalid request.*limit must/,
      ],
      [
        404,
        { message: 'Asset no encontrado' },
        /Not found.*Asset no encontrado/,
      ],
      [429, 'Too many', /Rate limited.*retry after 30 s/],
      [500, 'boom', /InfraWard API error 500/],
    ];
    for (const [status, body, message] of cases) {
      const { client } = clientWith(() => ({
        status,
        body,
        headers: { 'retry-after': '30' },
      }));
      await expect(client.get('/assets')).rejects.toMatchObject({
        status,
        message,
      });
    }
  });

  it('avisa si la respuesta no es JSON (URL de la web y no de la API)', async () => {
    const { client } = clientWith(() => ({ body: '<!doctype html>' }));
    await expect(client.get('/assets')).rejects.toThrow(/not JSON/);
  });

  it('devuelve null con una respuesta vacía', async () => {
    const { client } = clientWith(() => ({ status: 200 }));
    await expect(client.get('/assets/x/dns-check')).resolves.toBeNull();
  });

  it('explica un fallo de red o de tiempo sin enseñar el token', async () => {
    for (const err of [
      new TypeError('fetch failed'),
      new DOMException('t', 'TimeoutError'),
    ]) {
      const client = new InfraWardClient(
        {
          baseUrl: new URL('https://x.example/api'),
          token: TOKEN,
          timeoutMs: 1000,
        },
        (async () => {
          throw err;
        }) as typeof fetch,
      );
      const error = await client.get('/assets').catch((e: unknown) => e);
      expect(error).toBeInstanceOf(InfraWardApiError);
      expect((error as Error).message).toMatch(
        /Could not reach InfraWard at https:\/\/x.example/,
      );
      expect((error as Error).message).not.toContain(TOKEN);
    }
  });
});

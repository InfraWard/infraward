import { vi } from 'vitest';
import { InfraWardClient } from '../client.js';

export const TOKEN = `iwt_${'A'.repeat(43)}`;

export interface Recorded {
  url: URL;
  init: RequestInit;
}

/** fetch simulado: responde con `respond(url)` y guarda cada petición. */
export function mockFetch(
  respond: (url: URL) => {
    status?: number;
    body?: unknown;
    headers?: Record<string, string>;
  } = () => ({
    body: { items: [], total: 0 },
  }),
) {
  const calls: Recorded[] = [];
  const fn = vi.fn(
    async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : input);
      calls.push({ url, init: init ?? {} });
      const { status = 200, body, headers = {} } = respond(url);
      const text =
        typeof body === 'string'
          ? body
          : body === undefined
            ? ''
            : JSON.stringify(body);
      return new Response(text, { status, headers });
    },
  );
  return { fetch: fn as unknown as typeof fetch, calls };
}

export function clientWith(
  respond?: Parameters<typeof mockFetch>[0],
  baseUrl = 'https://infraward.example.com/api',
) {
  const mock = mockFetch(respond);
  const client = new InfraWardClient(
    { baseUrl: new URL(baseUrl), token: TOKEN, timeoutMs: 5_000 },
    mock.fetch,
  );
  return { client, calls: mock.calls };
}

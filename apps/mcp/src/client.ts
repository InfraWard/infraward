import { API_TOKEN_READ_ONLY, SESSION_REQUIRED } from '@infraward/shared-types';
import type { McpConfig } from './config.js';

export type QueryScalar = string | number | boolean;
export type QueryValue =
  QueryScalar | readonly QueryScalar[] | null | undefined;
export type Query = Record<string, QueryValue>;

/** Error de la API (o de la red) con un mensaje pensado para el modelo que llamó a la herramienta. */
export class InfraWardApiError extends Error {
  override readonly name = 'InfraWardApiError';

  constructor(
    message: string,
    readonly status: number | null,
    readonly code?: string,
  ) {
    super(message);
  }
}

/** Codifica un segmento de ruta (ids, CVE): nunca puede añadir `/`, `?` ni `..`. */
export function segment(value: string): string {
  if (value === '.' || value === '..')
    throw new InfraWardApiError(`Invalid path segment: ${value}`, null);
  return encodeURIComponent(value);
}

interface ErrorBody {
  message?: unknown;
  code?: unknown;
}

function messageOf(body: ErrorBody | null): string | undefined {
  if (!body) return undefined;
  const { message } = body;
  if (typeof message === 'string') return message;
  if (Array.isArray(message))
    return message.filter((m) => typeof m === 'string').join('; ');
  return undefined;
}

function explain(
  status: number,
  path: string,
  body: ErrorBody | null,
  retryAfter: string | null,
) {
  const code = typeof body?.code === 'string' ? body.code : undefined;
  const detail = messageOf(body);
  const suffix = detail ? ` (${detail})` : '';
  switch (status) {
    case 401:
      return {
        code,
        message:
          'InfraWard rejected the API token (401): it is invalid, expired or revoked, or its user ' +
          'is disabled. Create a new one in Settings › API tokens and update INFRAWARD_TOKEN.',
      };
    case 403:
      if (code === SESSION_REQUIRED)
        return {
          code,
          message: `GET ${path} is only available from the web session, not with an API token (403 ${code}).`,
        };
      if (code === API_TOKEN_READ_ONLY)
        return { code, message: `The API token is read-only (403 ${code}).` };
      return {
        code,
        message:
          `Forbidden (403${code ? ` ${code}` : ''}): the token's user does not have permission ` +
          `for GET ${path}${suffix}.`,
      };
    case 404:
      return { code, message: `Not found (404): GET ${path}${suffix}.` };
    case 400:
      return {
        code,
        message: `Invalid request (400) for GET ${path}${suffix}.`,
      };
    case 429:
      return {
        code,
        message: `Rate limited by InfraWard (429)${retryAfter ? `; retry after ${retryAfter} s` : ''}.`,
      };
    default:
      return {
        code,
        message: `InfraWard API error ${status} for GET ${path}${suffix}.`,
      };
  }
}

/**
 * Cliente mínimo de la API REST. **Solo hace GET**: no tiene ningún otro método, así que ninguna
 * herramienta del servidor MCP puede escribir aunque el token tuviera alcance `role`.
 */
export class InfraWardClient {
  constructor(
    private readonly config: Pick<McpConfig, 'baseUrl' | 'token' | 'timeoutMs'>,
    private readonly fetchFn: typeof fetch = globalThis.fetch,
  ) {}

  /** URL de `path` (que empieza por `/`, con los segmentos ya codificados) bajo la URL base. */
  url(path: string, query: Query = {}): URL {
    if (!path.startsWith('/'))
      throw new Error(`path must start with "/": ${path}`);
    const url = new URL(this.config.baseUrl);
    url.pathname = `${url.pathname.replace(/\/+$/, '')}${path}`;
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === '') continue;
      for (const v of Array.isArray(value) ? value : [value])
        url.searchParams.append(key, String(v));
    }
    return url;
  }

  async get<T>(path: string, query?: Query): Promise<T> {
    const url = this.url(path, query);
    let response: Response;
    try {
      response = await this.fetchFn(url, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${this.config.token}`,
          'User-Agent': 'infraward-mcp',
        },
        // Una redirección (p. ej. http → https) podría llevarse el token a otro sitio.
        redirect: 'error',
        signal: AbortSignal.timeout(this.config.timeoutMs),
      });
    } catch (err) {
      const reason =
        err instanceof Error &&
        (err.name === 'TimeoutError' || err.name === 'AbortError')
          ? `timed out after ${this.config.timeoutMs} ms`
          : err instanceof Error
            ? err.message
            : String(err);
      throw new InfraWardApiError(
        `Could not reach InfraWard at ${this.config.baseUrl.origin} (${reason}). ` +
          'Check INFRAWARD_URL (redirects are not followed: use the final https URL).',
        null,
      );
    }

    const text = await response.text();
    if (!response.ok) {
      let body: ErrorBody | null;
      try {
        body = JSON.parse(text) as ErrorBody;
      } catch {
        body = null;
      }
      const { message, code } = explain(
        response.status,
        path,
        body,
        response.headers.get('retry-after'),
      );
      throw new InfraWardApiError(message, response.status, code);
    }
    if (!text) return null as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new InfraWardApiError(
        `InfraWard answered GET ${path} with something that is not JSON: is INFRAWARD_URL the ` +
          'API base URL (e.g. https://infraward.example.com/api) and not the web app?',
        response.status,
      );
    }
  }
}

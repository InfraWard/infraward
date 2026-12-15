import { API_TOKEN_PREFIX } from '@infraward/shared-types';

/** Configuración del servidor MCP, leída de las variables de entorno. */
export interface McpConfig {
  /** URL base de la API (sin barra final), p. ej. `https://infraward.example.com/api`. */
  baseUrl: URL;
  /** Token de API personal (`iwt_…`). Nunca se escribe en un log ni en una respuesta. */
  token: string;
  /** Tiempo máximo de cada petición a la API. */
  timeoutMs: number;
  /** Caracteres como mucho del texto de cada respuesta de una herramienta. */
  maxOutputChars: number;
}

export class ConfigError extends Error {
  override readonly name = 'ConfigError';
}

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_OUTPUT_CHARS = 60_000;
const TOKEN_PATTERN = new RegExp(`^${API_TOKEN_PREFIX}[A-Za-z0-9_-]{20,}$`);

function positiveInt(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  { min, max }: { min: number; max: number },
): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max)
    throw new ConfigError(
      `${name} must be an integer between ${min} and ${max}`,
    );
  return value;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): McpConfig {
  const rawUrl = env.INFRAWARD_URL?.trim();
  if (!rawUrl)
    throw new ConfigError(
      'INFRAWARD_URL is required (the API base URL, e.g. https://infraward.example.com/api)',
    );
  let baseUrl: URL;
  try {
    baseUrl = new URL(rawUrl);
  } catch {
    throw new ConfigError('INFRAWARD_URL is not a valid URL');
  }
  if (baseUrl.protocol !== 'https:' && baseUrl.protocol !== 'http:')
    throw new ConfigError('INFRAWARD_URL must use http or https');
  if (baseUrl.username || baseUrl.password)
    throw new ConfigError('INFRAWARD_URL must not carry credentials');
  if (baseUrl.search || baseUrl.hash)
    throw new ConfigError(
      'INFRAWARD_URL must not have a query string or fragment',
    );
  baseUrl.pathname = baseUrl.pathname.replace(/\/+$/, '');

  const token = env.INFRAWARD_TOKEN?.trim();
  if (!token)
    throw new ConfigError(
      'INFRAWARD_TOKEN is required (a personal API token, created in Settings › API tokens)',
    );
  // Sin repetir el valor en el mensaje: acabaría en el log del cliente MCP.
  if (!TOKEN_PATTERN.test(token))
    throw new ConfigError(
      `INFRAWARD_TOKEN does not look like an InfraWard API token (${API_TOKEN_PREFIX}…)`,
    );

  return {
    baseUrl,
    token,
    timeoutMs: positiveInt(env, 'INFRAWARD_TIMEOUT_MS', DEFAULT_TIMEOUT_MS, {
      min: 1_000,
      max: 300_000,
    }),
    maxOutputChars: positiveInt(
      env,
      'INFRAWARD_MAX_OUTPUT_CHARS',
      DEFAULT_MAX_OUTPUT_CHARS,
      { min: 1_000, max: 1_000_000 },
    ),
  };
}

import { SECRET_REF_PREFIX } from '@infraward/shared-types';
import { InvalidSecretRefError } from './errors.js';

export interface SecretRef {
  provider: string;
  path: string;
  field?: string;
}

const PROVIDER = /^[a-z][a-z0-9-]*$/;
const SEGMENT = /^[A-Za-z0-9._-]+$/;
const FIELD = /^[A-Za-z0-9._-]+$/;
const MAX_LENGTH = 1024;

/**
 * Valida y descompone `secret://<proveedor>/<ruta>#<campo>` (campo opcional).
 * La ruta son segmentos `[A-Za-z0-9._-]` separados por `/`, sin vacíos, `.` ni `..`.
 */
export function parseSecretRef(ref: string): SecretRef {
  if (typeof ref !== 'string' || ref.length > MAX_LENGTH) {
    throw new InvalidSecretRefError(
      `must be a text of up to ${MAX_LENGTH} characters`,
    );
  }
  if (!ref.startsWith(SECRET_REF_PREFIX)) {
    throw new InvalidSecretRefError(`must start with ${SECRET_REF_PREFIX}`);
  }
  const rest = ref.slice(SECRET_REF_PREFIX.length);
  const hash = rest.indexOf('#');
  const location = hash === -1 ? rest : rest.slice(0, hash);
  const field = hash === -1 ? undefined : rest.slice(hash + 1);

  const slash = location.indexOf('/');
  if (slash === -1) {
    throw new InvalidSecretRefError(
      'the path is missing (secret://<provider>/<path>)',
    );
  }
  const provider = location.slice(0, slash);
  const path = location.slice(slash + 1);

  if (!PROVIDER.test(provider)) {
    throw new InvalidSecretRefError(
      'the provider only allows lowercase letters, digits and hyphens and starts with a letter',
    );
  }
  const segments = path.split('/');
  if (segments.some((s) => !SEGMENT.test(s) || s === '.' || s === '..')) {
    throw new InvalidSecretRefError(
      'the path is [A-Za-z0-9._-] segments separated by /, without empty ones, . or ..',
    );
  }
  if (field !== undefined && !FIELD.test(field)) {
    throw new InvalidSecretRefError('the field only allows [A-Za-z0-9._-]');
  }
  return field === undefined ? { provider, path } : { provider, path, field };
}

/** Construye la referencia canónica (y la valida). */
export function formatSecretRef({ provider, path, field }: SecretRef): string {
  const fragment = field === undefined ? '' : `#${field}`;
  const ref = `${SECRET_REF_PREFIX}${provider}/${path}${fragment}`;
  parseSecretRef(ref);
  return ref;
}

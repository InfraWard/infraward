import type { SecretErrorCode } from '@infraward/shared-types';

/**
 * Error de secretos. El mensaje solo describe la referencia (proveedor, ruta, campo) o
 * la clave (su id): **nunca** contiene el valor de un secreto ni material de claves.
 */
export class SecretError extends Error {
  constructor(
    readonly code: SecretErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'SecretError';
  }
}

export class InvalidSecretRefError extends SecretError {
  constructor(reason: string) {
    super('invalid_ref', `Invalid secret reference: ${reason}`);
    this.name = 'InvalidSecretRefError';
  }
}

export class SecretProviderNotConfiguredError extends SecretError {
  constructor(provider: string) {
    super(
      'provider_not_configured',
      `Secrets provider not configured: ${provider}`,
    );
    this.name = 'SecretProviderNotConfiguredError';
  }
}

export class SecretNotFoundError extends SecretError {
  constructor(provider: string, path: string) {
    super('not_found', `Secret not found: ${provider}/${path}`);
    this.name = 'SecretNotFoundError';
  }
}

export class SecretFieldNotFoundError extends SecretError {
  constructor(provider: string, path: string, field: string | undefined) {
    super(
      'field_not_found',
      field === undefined
        ? `Secret ${provider}/${path} has several fields: choose one with #field`
        : `Secret ${provider}/${path} has no field ${field}`,
    );
    this.name = 'SecretFieldNotFoundError';
  }
}

export class SecretKeyMismatchError extends SecretError {
  constructor(provider: string, path: string, stored: string, loaded: string) {
    super(
      'key_mismatch',
      `Secret ${provider}/${path} was encrypted with key ${stored} and key ${loaded} is loaded`,
    );
    this.name = 'SecretKeyMismatchError';
  }
}

export class SecretDecryptionError extends SecretError {
  constructor(provider: string, path: string) {
    super(
      'decryption_failed',
      `Could not decrypt ${provider}/${path}: tampered data or a row that does not belong to that path`,
    );
    this.name = 'SecretDecryptionError';
  }
}

/**
 * Fallo del proveedor (sin conexión, permiso denegado, respuesta inesperada…). El motivo es
 * el tipo de fallo o el estado HTTP: nunca el cuerpo de la respuesta ni credenciales.
 */
export class SecretProviderError extends SecretError {
  constructor(provider: string, path: string | undefined, reason: string) {
    super(
      'provider_error',
      path === undefined
        ? `Secrets provider ${provider}: ${reason}`
        : `Secrets provider ${provider} (${path}): ${reason}`,
    );
    this.name = 'SecretProviderError';
  }
}

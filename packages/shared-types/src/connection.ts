import type { AssetConnection, HostKeyFingerprint } from './enrollment.js';

/**
 * Cambio de dirección de un servidor (issue #9, DESIGN §8): nueva IP, otro nombre DNS u otro
 * puerto sin darlo de baja. El usuario de la conexión no cambia (lo fija el alta).
 */
export interface UpdateConnectionRequest {
  host?: string;
  port?: number;
}

/** Por qué no se pudo comprobar la host key en una dirección. */
export const CONNECTION_CHECK_FAILURES = [
  /** La dirección responde, pero ninguna host key es la fijada. */
  'host_key_mismatch',
  /** No responde o no ofrece host keys (o el worker no contestó a tiempo). */
  'unreachable',
] as const;
export type ConnectionCheckFailure = (typeof CONNECTION_CHECK_FAILURES)[number];

/** Respuesta de `PATCH /assets/:id/connection`. */
export interface ConnectionChangeResponse {
  connection: AssetConnection;
  previous: AssetConnection | null;
  hostKeyFingerprint: string;
  /** Recolección encolada en la dirección nueva (null si no se pudo encolar). */
  collectJobId: string | null;
}

/** De dónde sale una dirección sugerida (nunca se aplica sola). */
export const CONNECTION_SUGGESTION_SOURCES = ['proxmox', 'dns'] as const;
export type ConnectionSuggestionSource =
  (typeof CONNECTION_SUGGESTION_SOURCES)[number];

/** Dirección nueva sugerida para un servidor que ha dejado de responder. */
export interface ConnectionSuggestion {
  host: string;
  source: ConnectionSuggestionSource;
  /** Asset del que sale (CT/VM de Proxmox o registro DNS). */
  sourceAssetId: string | null;
  sourceAssetName: string | null;
  suggestedAt: string;
}

/**
 * `POST /assets/:id/merge-into-original` (sobre el duplicado). Si las host keys fijadas del
 * original y del duplicado son distintas (servidor reinstalado y dado de alta otra vez), el
 * original adopta la del duplicado, que leyó el script de alta en el propio servidor: hace falta
 * `assets.host_key` (solo admin) y escribir el nombre del original (`confirmName`).
 */
export interface MergeDuplicateRequest {
  confirmName?: string;
}

/** Une un duplicado con su original: el original se queda con la conexión y las credenciales. */
export interface MergeDuplicateResponse {
  originalId: string;
  retiredId: string;
  collectJobId: string | null;
}

/** Lee las host keys de una dirección (sin autenticarse). Job corto, sin historial. */
export interface ConnectionVerifyJobData {
  host: string;
  port: number;
}

export interface ConnectionVerifyJobResult {
  scanned: HostKeyFingerprint[];
  /** Mensaje apto para mostrarse si no respondió (null si respondió). */
  error: string | null;
}

import { uiText } from './i18n.js';
import { hasPermission, PERMISSIONS, type Permission, type UserRole } from './auth.js';

/** Código del 403 de la sesión intermedia del login: falta el segundo factor (POST /auth/mfa/verify). */
export const MFA_PENDING = 'mfa_pending';
/** Código del 403 de un admin local sin TOTP: debe configurarlo antes de seguir. */
export const MFA_SETUP_REQUIRED = 'mfa_setup_required';
/** Código del 403 de una acción sensible sin una reautenticación reciente (step-up). */
export const RECENT_AUTH_REQUIRED = 'recent_auth_required';
/** Código del 403 de una acción sensible de un usuario local que no tiene TOTP. */
export const MFA_REQUIRED_FOR_ACTION = 'mfa_required_for_action';

/** Ventana por defecto de la reautenticación reciente (segundos; REAUTH_MAX_AGE). */
export const REAUTH_MAX_AGE_DEFAULT = 600;
/** Códigos de recuperación que se generan cada vez. */
export const RECOVERY_CODES_COUNT = 10;

/**
 * Acciones sensibles (DESIGN §14): exigen identidad confirmada hace poco, además de la sesión.
 * Única lista: la API la aplica con `@RecentAuth(acción)` (un test compara las rutas con ella) y
 * la web enseña su etiqueta en el diálogo de reautenticación.
 */
export const SENSITIVE_ACTIONS = {
  get 'asset.purge'() {
    return uiText('mfa.purgar_un_asset');
  },
  get 'asset.connection_change'() {
    return uiText('mfa.cambiar_la_direccion_de');
  },
  get 'asset.merge_duplicate'() {
    return uiText('mfa.unir_un_duplicado_con');
  },
  get 'user.role_change'() {
    return uiText('mfa.cambiar_el_rol_de');
  },
  get 'user.deactivate'() {
    return uiText('mfa.desactivar_un_usuario');
  },
  get 'user.mfa_reset'() {
    return uiText('mfa.restablecer_la_verificacion_en');
  },
  get 'api_token.create_write'() {
    return uiText('mfa.crear_un_token_de');
  },
  get 'mfa.disable'() {
    return uiText('mfa.desactivar_tu_verificacion_en');
  },
  get 'mfa.replace'() {
    return uiText('mfa.cambiar_el_dispositivo_de');
  },
  get 'mfa.recovery_regenerate'() {
    return uiText('mfa.generar_codigos_de_recuperacion');
  },
  get 'terminal.open'() {
    return uiText('mfa.abrir_una_terminal');
  },
  get 'vault.reveal'() {
    return uiText('mfa.revelar_una_credencial_de');
  },
  get 'vault.version_restore'() {
    return uiText('mfa.restaurar_una_version_anterior');
  },
  get 'vault.settings_change'() {
    return uiText('mfa.cambiar_los_ajustes_de');
  },
  get 'admin_access.enable'() {
    return uiText('mfa.activar_el_acceso_interactivo');
  },
  get 'access.grant'() {
    return uiText('mfa.dar_acceso_a_la');
  },
  get 'alerts.channel_change'() {
    return uiText('mfa.cambiar_los_canales_de');
  },
} as const;
export type SensitiveAction = keyof typeof SENSITIVE_ACTIONS;

/** Cómo se reautentica el usuario de la sesión: código TOTP (local) o login en el proveedor (OIDC). */
export type ReauthMethod = 'totp' | 'oidc';

/** Cuerpo del 403 `recent_auth_required` / `mfa_required_for_action`. */
export interface RecentAuthError {
  statusCode: 403;
  code: typeof RECENT_AUTH_REQUIRED | typeof MFA_REQUIRED_FOR_ACTION;
  message: string;
  action: SensitiveAction;
  /** null con un token de API: no hay forma de reautenticarse (solo desde la web). */
  method: ReauthMethod | null;
}

/** Permisos que solo leen: un token `role` de quien solo tiene estos no escribe. */
const READ_PERMISSIONS: ReadonlySet<Permission> = new Set<Permission>([
  'secrets.status',
  'audit.read',
  'users.read',
]);

/** ¿Puede escribir algo este rol? (un token de API `role` suyo es «de escritura»). */
export function roleCanWrite(role: UserRole): boolean {
  return PERMISSIONS.some((p) => !READ_PERMISSIONS.has(p) && hasPermission(role, p));
}

/** Código TOTP (6 dígitos) o de recuperación (`xxxx-xxxx-xxxx-xxxx`). */
export interface MfaCodeRequest {
  code: string;
}

/** Alta de TOTP (POST /auth/mfa/setup): se enseña una vez y no se guarda en claro. */
export interface MfaSetupResponse {
  /** `otpauth://totp/…` (lo que lleva el QR). */
  otpauthUri: string;
  /** El secreto en base32, para teclearlo a mano. */
  secret: string;
  /** QR en PNG como `data:image/png;base64,…`. */
  qrDataUrl: string;
}

/** Los códigos de recuperación se devuelven una sola vez (en la BD, solo su sha256). */
export interface RecoveryCodesResponse {
  recoveryCodes: string[];
}

/** Estado de la verificación en dos pasos del usuario (en el perfil y en Usuarios). */
export interface MfaStatus {
  /** Tiene TOTP activo. */
  enabled: boolean;
  /** Códigos de recuperación sin usar. */
  recoveryCodesLeft: number;
  /** Le es obligatorio (admin local). */
  required: boolean;
}

/** POST /auth/reauth: hasta cuándo vale la reautenticación (ISO). */
export interface ReauthResponse {
  reauthenticatedUntil: string;
}

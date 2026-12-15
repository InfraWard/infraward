/**
 * Accesos a los servidores (issue #11, fase 1; DESIGN §19): lo que el ayudante de root (sudoers v9)
 * lee del log de autenticación en cada recolección, ya filtrado en el servidor.
 */
export const AUTH_EVENT_KINDS = [
  /** Login SSH correcto. */
  'ssh_ok',
  /** Login SSH fallido de un usuario que existe. */
  'ssh_fail',
  /** Intento SSH con un usuario que no existe. */
  'ssh_invalid_user',
  'sudo_ok',
  /** Contraseña de sudo incorrecta o usuario fuera del sudoers. */
  'sudo_fail',
  'su_ok',
  'su_fail',
] as const;
export type AuthEventKind = (typeof AUTH_EVENT_KINDS)[number];

/** Cuentas del propio InfraWard: sus accesos por clave o certificado no avisan. */
export const INFRAWARD_ACCOUNTS = ['inventory', 'infraward-admin'] as const;

export interface AuthEvent {
  id: string;
  assetId: string;
  at: string;
  kind: AuthEventKind;
  user: string | null;
  sourceIp: string | null;
  /** El de SSH (`publickey`, `password`…) o, en `su`, el usuario al que se cambia. */
  method: string | null;
}

export interface AuthEventPage {
  items: AuthEvent[];
  total: number;
}

export interface AuthEventQuery {
  kind?: AuthEventKind;
  limit?: number;
  offset?: number;
}

/** Huella de una clave de `authorized_keys` (nunca la clave ni su comentario). */
export interface AuthKeyFingerprint {
  user: string;
  fingerprint: string;
}

/** Red desde la que alguien entró por SSH en un asset (/24 en IPv4, /64 en IPv6). */
export interface AuthKnownSource {
  network: string;
  users: string[];
  firstSeen: string;
  lastSeen: string;
}

/** Resumen de la pestaña «Accesos». */
export interface AuthOverview {
  /** Cuándo se leyó el log por última vez (null = nunca: sudoers anterior a v9 o desactivado). */
  readAt: string | null;
  sources: AuthKnownSource[];
  keys: (AuthKeyFingerprint & { firstSeen: string })[];
}

/** Reglas de aviso (Ajustes › Seguridad); se guardan en `app_settings.auth_alerts`. */
export interface AuthAlertSettings {
  /** Fallos de SSH desde una misma IP en la ventana que hacen una ráfaga. */
  failBurst: number;
  failWindowMinutes: number;
  rootLogin: boolean;
  /** Login correcto desde una red que no se había visto en ese asset. */
  newSource: boolean;
  /** sudo fallido o de un usuario que no lo usaba. */
  sudo: boolean;
  /** Claves añadidas o quitadas en `authorized_keys`. */
  keys: boolean;
}

export const DEFAULT_AUTH_ALERT_SETTINGS: AuthAlertSettings = {
  failBurst: 20,
  failWindowMinutes: 10,
  rootLogin: true,
  newSource: true,
  sudo: true,
  keys: true,
};

export const AUTH_FAIL_BURST_MAX = 10_000;
export const AUTH_FAIL_WINDOW_MAX = 1440;

/** Por qué avisa una regla (los `items` de la notificación `auth_alert` llevan el detalle). */
export const AUTH_ALERT_RULES = [
  'fail_burst',
  'root_login',
  'new_source',
  'sudo_fail',
  'sudo_new_user',
  'keys_changed',
] as const;
export type AuthAlertRule = (typeof AUTH_ALERT_RULES)[number];

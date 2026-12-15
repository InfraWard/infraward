import type { ParsedAuthEvent } from '@infraward/connectors';
import {
  INFRAWARD_ACCOUNTS,
  uiMessage,
  type AuthAlertRule,
  type AuthAlertSettings,
  type AuthKeyFingerprint,
  type UiMessage,
} from '@infraward/shared-types';
import { isIP } from 'node:net';

/** Aviso de una regla, con su texto para la notificación. */
export interface AuthAlert {
  rule: AuthAlertRule;
  text: UiMessage;
}

export interface AuthRulesInput {
  /** Eventos nuevos de esta lectura, en orden. */
  events: readonly ParsedAuthEvent[];
  /** Redes desde las que ya se había entrado por SSH en el asset. */
  knownNetworks: ReadonlySet<string>;
  /** Usuarios que ya habían usado sudo con éxito en el asset. */
  knownSudoUsers: ReadonlySet<string>;
  /** Huellas guardadas de la lectura anterior. */
  previousKeys: readonly AuthKeyFingerprint[];
  currentKeys: readonly AuthKeyFingerprint[];
  settings: AuthAlertSettings;
  /** Primera lectura del asset: solo se aprende, no se avisa. */
  firstRead: boolean;
  /** IPs desde las que entra InfraWard (la del worker en esta recolección y `AUTH_OWN_SOURCES`). */
  ownSources?: ReadonlySet<string>;
}

const OWN = new Set<string>(INFRAWARD_ACCOUNTS);
/** Métodos con los que entran las cuentas de InfraWard (clave o certificado de la CA). */
const OWN_METHODS = new Set(['publickey']);

/**
 * Acceso propio de InfraWard: `inventory` o `infraward-admin` por clave o certificado **desde una
 * IP de InfraWard** (`ownSources`: la del worker en esta recolección y `AUTH_OWN_SOURCES`), y su
 * sudo y su con éxito (el ayudante de root en cada recolección, la terminal; el log no dice desde
 * dónde). Nunca lo son los fallos (sudo o su fallido de esas cuentas es raro y hay que verlo), ni
 * un login por contraseña o desde otra IP: con la clave robada, eso es justo lo que hay que avisar.
 */
export function isOwnAccess(
  e: ParsedAuthEvent,
  ownSources: ReadonlySet<string> = new Set(),
): boolean {
  if (!e.user || !OWN.has(e.user)) return false;
  if (e.kind === 'sudo_ok' || e.kind === 'su_ok') return true;
  return (
    e.kind === 'ssh_ok' &&
    OWN_METHODS.has(e.method ?? '') &&
    !!e.sourceIp &&
    ownSources.has(normalizeIp(e.sourceIp))
  );
}

/** Misma IP escrita de dos formas (`::ffff:192.0.2.5`, mayúsculas en IPv6). */
export function normalizeIp(ip: string): string {
  const lower = ip.toLowerCase();
  return lower.startsWith('::ffff:') && isIP(lower.slice(7)) === 4 ? lower.slice(7) : lower;
}

/** Red de una IP: /24 en IPv4 y /64 en IPv6 (null si no es una IP). */
export function networkOf(ip: string | null): string | null {
  if (!ip) return null;
  const family = isIP(ip);
  if (family === 4) return `${ip.split('.').slice(0, 3).join('.')}.0/24`;
  if (family !== 6) return null;
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = ip.includes('::')
    ? [...left, ...Array<string>(8 - left.length - right.length).fill('0'), ...right]
    : left;
  return `${groups
    .slice(0, 4)
    .map((g) => g.replace(/^0+(?=.)/, ''))
    .join(':')}::/64`;
}

/** Máximo de fallos de SSH desde una IP dentro de cualquier ventana de `minutes`. */
function burstOf(times: number[], minutes: number): number {
  const window = minutes * 60_000;
  let best = 0;
  let start = 0;
  for (let end = 0; end < times.length; end++) {
    while (times[end]! - times[start]! > window) start++;
    best = Math.max(best, end - start + 1);
  }
  return best;
}

/**
 * Reglas de aviso de accesos (issue #11, DESIGN §19), puras: ráfagas de fallos de SSH, login de
 * root, login desde una red nueva, sudo fallido o de un usuario que no lo usaba y cambios en
 * `authorized_keys`. La primera lectura de un asset solo aprende. Los accesos de InfraWard (clave
 * o certificado de sus cuentas desde sus IPs, y su sudo con éxito) no cuentan.
 */
export function evaluateAuthRules(input: AuthRulesInput): AuthAlert[] {
  if (input.firstRead) return [];
  const { settings } = input;
  const alerts: AuthAlert[] = [];
  const own = input.ownSources ?? new Set<string>();
  const events = input.events.filter((e) => !isOwnAccess(e, own));

  const fails = new Map<string, number[]>();
  for (const e of events)
    if ((e.kind === 'ssh_fail' || e.kind === 'ssh_invalid_user') && e.sourceIp)
      fails.set(e.sourceIp, [...(fails.get(e.sourceIp) ?? []), e.at.getTime()]);
  for (const [ip, times] of fails) {
    const burst = burstOf([...times].sort((a, b) => a - b), settings.failWindowMinutes);
    if (burst >= settings.failBurst)
      alerts.push({
        rule: 'fail_burst',
        text: uiMessage('messages.auth.burst', { count: burst, ip, minutes: settings.failWindowMinutes }),
      });
  }

  const logins = events.filter((e) => e.kind === 'ssh_ok');
  if (settings.rootLogin)
    for (const e of logins.filter((l) => l.user === 'root'))
      alerts.push({
        rule: 'root_login',
        text: uiMessage('messages.auth.root_login', {
          from: e.sourceIp ? uiMessage('messages.auth.from', { ip: e.sourceIp }) : '',
          method: e.method ?? '?',
        }),
      });

  if (settings.newSource) {
    const seen = new Set(input.knownNetworks);
    for (const e of logins) {
      const network = networkOf(e.sourceIp);
      if (!network || seen.has(network)) continue;
      seen.add(network);
      alerts.push({
        rule: 'new_source',
        text: uiMessage('messages.auth.new_network', {
          user: e.user ?? '?',
          ip: e.sourceIp,
          method: e.method ?? '?',
        }),
      });
    }
  }

  if (settings.sudo) {
    const failed = new Set(events.filter((e) => e.kind === 'sudo_fail').map((e) => e.user ?? '?'));
    for (const user of failed)
      alerts.push({ rule: 'sudo_fail', text: uiMessage('messages.auth.sudo_fail', { user }) });
    const fresh = new Set(
      events
        .filter((e) => e.kind === 'sudo_ok' && e.user && !input.knownSudoUsers.has(e.user))
        .map((e) => e.user!),
    );
    for (const user of fresh)
      alerts.push({ rule: 'sudo_new_user', text: uiMessage('messages.auth.sudo_new_user', { user }) });
  }

  if (settings.keys) {
    const key = (k: AuthKeyFingerprint) => `${k.user}\0${k.fingerprint}`;
    const before = new Set(input.previousKeys.map(key));
    const after = new Set(input.currentKeys.map(key));
    // También las de `inventory` e `infraward-admin`: una clave nueva en ellas es lo más grave.
    const changed = (list: readonly AuthKeyFingerprint[], other: Set<string>) =>
      list.filter((k) => !other.has(key(k)));
    const added = changed(input.currentKeys, before);
    const removed = changed(input.previousKeys, after);
    for (const k of added)
      alerts.push({
        rule: 'keys_changed',
        text: uiMessage('messages.auth.key_added', { user: k.user, fingerprint: k.fingerprint }),
      });
    for (const k of removed)
      alerts.push({
        rule: 'keys_changed',
        text: uiMessage('messages.auth.key_removed', { user: k.user, fingerprint: k.fingerprint }),
      });
  }
  return alerts;
}

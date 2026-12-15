import { renderUiMessage } from '@infraward/shared-types';
import type { ParsedAuthEvent } from '@infraward/connectors';
import { DEFAULT_AUTH_ALERT_SETTINGS } from '@infraward/shared-types';
import { evaluateAuthRules, isOwnAccess, networkOf, type AuthRulesInput } from './auth-rules.js';

const at = (min: number) => new Date(Date.UTC(2026, 10, 3, 10, min));
const ev = (over: Partial<ParsedAuthEvent>): ParsedAuthEvent => ({
  at: at(0),
  kind: 'ssh_ok',
  user: 'alice',
  sourceIp: '192.0.2.5',
  method: 'publickey',
  ...over,
});

const input = (over: Partial<AuthRulesInput> = {}): AuthRulesInput => ({
  events: [],
  knownNetworks: new Set(['192.0.2.0/24']),
  knownSudoUsers: new Set(['alice']),
  previousKeys: [],
  currentKeys: [],
  settings: DEFAULT_AUTH_ALERT_SETTINGS,
  firstRead: false,
  ...over,
});

const rules = (over: Partial<AuthRulesInput>) => evaluateAuthRules(input(over)).map((a) => a.rule);

describe('networkOf', () => {
  it('/24 en IPv4 y /64 en IPv6 (también abreviada)', () => {
    expect(networkOf('203.0.113.9')).toBe('203.0.113.0/24');
    expect(networkOf('2001:db8::7')).toBe('2001:db8:0:0::/64');
    expect(networkOf('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64');
    expect(networkOf('x')).toBeNull();
  });
});

describe('evaluateAuthRules', () => {
  it('ráfaga de fallos desde una IP dentro de la ventana', () => {
    const fails = Array.from({ length: 20 }, (_, i) =>
      ev({ kind: i % 2 ? 'ssh_fail' : 'ssh_invalid_user', sourceIp: '203.0.113.9', at: at(i % 10) }),
    );
    expect(rules({ events: fails })).toEqual(['fail_burst']);
    // Repartidos en más tiempo que la ventana: no.
    const slow = fails.map((e, i) => ({ ...e, at: at(i * 2) }));
    expect(rules({ events: slow })).toEqual([]);
  });

  it('login de root y desde una red nueva', () => {
    expect(rules({ events: [ev({ user: 'root', sourceIp: '198.51.100.1', method: 'password' })] })).toEqual([
      'root_login',
      'new_source',
    ]);
    expect(rules({ events: [ev({})] })).toEqual([]);
  });

  it('sudo fallido o de un usuario que no lo usaba', () => {
    expect(
      rules({
        events: [ev({ kind: 'sudo_fail', user: 'bob' }), ev({ kind: 'sudo_ok', user: 'carol' }), ev({ kind: 'sudo_ok' })],
      }),
    ).toEqual(['sudo_fail', 'sudo_new_user']);
  });

  it('claves añadidas o quitadas, también en las cuentas de InfraWard', () => {
    const k = (user: string, n: string) => ({ user, fingerprint: `SHA256:${n.repeat(43)}` });
    const alerts = evaluateAuthRules(
      input({
        previousKeys: [k('alice', 'a'), k('inventory', 'i')],
        currentKeys: [k('alice', 'b'), k('inventory', 'j')],
      }),
    );
    expect(alerts.map((a) => renderUiMessage(a.text))).toEqual([
      `new key in the authorized_keys of alice (SHA256:${'b'.repeat(43)})`,
      `new key in the authorized_keys of inventory (SHA256:${'j'.repeat(43)})`,
      `key removed from the authorized_keys of alice (SHA256:${'a'.repeat(43)})`,
      `key removed from the authorized_keys of inventory (SHA256:${'i'.repeat(43)})`,
    ]);
  });

  it('los accesos de InfraWard por clave y desde sus IPs no avisan; por contraseña o desde otra IP, sí', () => {
    const ownIps = new Set(['198.51.100.1']);
    const own = ev({ user: 'inventory', sourceIp: '198.51.100.1' });
    expect(isOwnAccess(own, ownIps)).toBe(true);
    expect(isOwnAccess(ev({ user: 'inventory', sourceIp: '::ffff:198.51.100.1' }), ownIps)).toBe(true);
    // Sin saber desde dónde entra InfraWard, nada es propio.
    expect(isOwnAccess(own)).toBe(false);
    expect(isOwnAccess(ev({ kind: 'sudo_ok', user: 'infraward-admin' }))).toBe(true);
    expect(rules({ events: [own, ev({ kind: 'sudo_ok', user: 'inventory' })], ownSources: ownIps })).toEqual([]);
    expect(rules({ events: [{ ...own, method: 'password' }], ownSources: ownIps })).toEqual(['new_source']);
    // Con la clave de inventory desde otra IP: es justo lo que hay que avisar.
    expect(rules({ events: [{ ...own, sourceIp: '203.0.113.9' }], ownSources: ownIps })).toEqual(['new_source']);
  });

  it('los fallos de sudo y su de las cuentas de InfraWard sí avisan', () => {
    expect(isOwnAccess(ev({ kind: 'sudo_fail', user: 'inventory' }))).toBe(false);
    expect(isOwnAccess(ev({ kind: 'su_fail', user: 'infraward-admin' }))).toBe(false);
    expect(rules({ events: [ev({ kind: 'sudo_fail', user: 'inventory' })] })).toEqual(['sudo_fail']);
  });

  it('la primera lectura solo aprende; y cada regla se puede apagar', () => {
    const root = ev({ user: 'root', sourceIp: '198.51.100.1' });
    expect(rules({ events: [root], firstRead: true })).toEqual([]);
    expect(
      rules({ events: [root], settings: { ...DEFAULT_AUTH_ALERT_SETTINGS, rootLogin: false, newSource: false } }),
    ).toEqual([]);
  });
});

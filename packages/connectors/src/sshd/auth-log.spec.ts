import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AUTH_LOG_SCRIPT, parseAuthLog, parseAuthTimestamp, sourceIpOf } from './auth-log.js';

const FP = `SHA256:${'k'.repeat(43)}`;

const JOURNAL = [
  '2026-11-03T10:00:00+0100 web-1 sshd[100]: Accepted publickey for inventory from 192.0.2.5 port 50000 ssh2: ED25519 SHA256:abc',
  '2026-11-03T10:00:01+0100 web-1 sshd[101]: Failed password for root from 203.0.113.9 port 40000 ssh2',
  '2026-11-03T10:00:02+0100 web-1 sshd[102]: Failed password for invalid user admin from 203.0.113.9 port 40001 ssh2',
  '2026-11-03T10:00:03+0100 web-1 sshd[103]: Invalid user oracle from 203.0.113.9 port 40002',
  '2026-11-03T10:00:04+0100 web-1 sshd-session[104]: Accepted password for alice from 2001:db8::7 port 40003 ssh2',
  '2026-11-03T10:00:05+0100 web-1 sudo[105]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow',
  '2026-11-03T10:00:06+0100 web-1 sudo[106]:      bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh',
  '2026-11-03T10:00:07+0100 web-1 su[107]: pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)',
  '2026-11-03T10:00:08+0100 web-1 su[108]: FAILED SU (to root) bob on pts/1',
  "2026-11-03T10:00:09+0100 web-1 sshd[109]: Accepted password for x';rm from 192.0.2.6 port 1 ssh2",
  '2026-11-03T10:00:10+0100 web-1 sshd[110]: Received disconnect from 192.0.2.6 port 1:11: bye',
].join('\n');

/**
 * Inyección: el nombre de un usuario que no existe lo elige quien se conecta y sshd lo escribe
 * tal cual, con espacios. Cada línea intenta pasar por otra cosa (otro tipo, otra IP, una IP que
 * no lo es y tumbaría el INSERT).
 */
const INJECTION = [
  // «Invalid user» con un «Accepted … from» dentro: sigue siendo un usuario inválido desde la IP real.
  '2026-11-03T11:00:00+0100 web-1 sshd[200]: Invalid user x from 10.9.9.9 port 1 Accepted password for root from 999.1.1.1 port 22 ssh2 from 203.0.113.5 port 4444',
  // «Failed … for invalid user» que imita un login de root con éxito desde otra IP.
  '2026-11-03T11:00:01+0100 web-1 sshd[201]: Failed password for invalid user root from 192.0.2.5 port 22 ssh2 from 203.0.113.5 port 4445 ssh2',
  // Un mensaje que no empieza por «Accepted» no es un login aunque lo contenga.
  '2026-11-03T11:00:02+0100 web-1 sshd[202]: Connection closed by invalid user Accepted publickey for inventory from 192.0.2.5 port 1 ssh2',
  // IP que no lo es (y con zona IPv6): el evento se queda sin IP, no rompe nada.
  '2026-11-03T11:00:03+0100 web-1 sshd[203]: Failed password for root from 999.1.1.1 port 22 ssh2',
  '2026-11-03T11:00:04+0100 web-1 sshd[204]: Failed password for root from fe80::1%eth0 port 22 ssh2',
  // sudo/su con el texto de otro tipo dentro de lo que escribe el usuario.
  '2026-11-03T11:00:05+0100 web-1 sudo[205]: pam_unix(sudo:auth): conversation failed alice : TTY=pts/0 ; COMMAND=/bin/true',
  '2026-11-03T11:00:06+0100 web-1 su[206]: x pam_unix(su:session): session opened for user root(uid=0) by eve(uid=1)',
].join('\n');

/** Ejecuta el script de verdad con `journalctl`, `getent` y `ssh-keygen` falsos. */
function run(since = '1793700000', journal = JOURNAL, linkSsh = false): string {
  const dir = mkdtempSync(join(tmpdir(), 'auth-log-'));
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  const home = join(dir, 'home', 'alice');
  const keysDir = linkSsh ? join(dir, 'elsewhere') : join(home, '.ssh');
  mkdirSync(keysDir, { recursive: true });
  if (linkSsh) {
    mkdirSync(home, { recursive: true });
    symlinkSync(keysDir, join(home, '.ssh'));
  }
  writeFileSync(join(keysDir, 'authorized_keys'), 'ssh-ed25519 AAAA alice@laptop\n');
  writeFileSync(join(dir, 'journal'), journal);
  // El dueño de ~/.ssh debe ser el usuario: el del proceso que ejecuta el test.
  const uid = process.getuid?.() ?? 1000;
  const tool = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(bin, name), 0o755);
  };
  tool('journalctl', `case "$*" in *--since*) printf '%s\\n' "$@" > ${dir}/args; cat ${dir}/journal ;; *) echo x ;; esac`);
  tool('getent', `echo "alice:x:${uid}:${uid}::${home}:/bin/bash"; echo "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin"`);
  tool('ssh-keygen', `echo "256 ${FP} alice@laptop (ED25519)"`);
  return execFileSync('sh', ['-c', AUTH_LOG_SCRIPT, 'sh', since], {
    env: { PATH: `${bin}:/usr/bin:/bin` },
    encoding: 'utf8',
  });
}

describe('AUTH_LOG_SCRIPT', () => {
  it('normaliza los accesos sin el comando de sudo ni el comentario de las claves', () => {
    const out = run();
    expect(out).not.toContain('shadow');
    expect(out).not.toContain('laptop');
    expect(out).not.toContain('disconnect');
    const { events, keys } = parseAuthLog(out, new Date('2026-11-03T12:00:00Z'));
    expect(events.map((e) => [e.kind, e.user, e.sourceIp, e.method])).toEqual([
      ['ssh_ok', 'inventory', '192.0.2.5', 'publickey'],
      ['ssh_fail', 'root', '203.0.113.9', 'password'],
      ['ssh_invalid_user', 'admin', '203.0.113.9', 'password'],
      ['ssh_invalid_user', 'oracle', '203.0.113.9', null],
      ['ssh_ok', 'alice', '2001:db8::7', 'password'],
      ['sudo_ok', 'alice', null, null],
      ['sudo_fail', 'bob', null, null],
      ['su_ok', 'alice', null, 'root'],
      ['su_fail', 'bob', null, 'root'],
      // Un usuario con caracteres raros no sale tal cual.
      ['ssh_ok', null, '192.0.2.6', 'password'],
    ]);
    expect(events[0]!.at.toISOString()).toBe('2026-11-03T09:00:00.000Z');
    expect(keys).toEqual([{ user: 'alice', fingerprint: FP }]);
  });

  it('empieza con la zona del servidor', () => {
    expect(run().split('\n')[0]).toMatch(/^Z\t[+-]\d{4}\t\d{10}$/);
    const { serverNow } = parseAuthLog(run());
    expect(Math.abs(serverNow!.getTime() - Date.now())).toBeLessThan(60_000);
  });

  it('un usuario inventado no cambia el tipo de evento ni la IP (inyección en el log)', () => {
    const out = run('1793700000', INJECTION);
    const { events } = parseAuthLog(out, new Date('2026-11-03T12:00:00Z'));
    expect(events.map((e) => [e.kind, e.user, e.sourceIp, e.method])).toEqual([
      ['ssh_invalid_user', null, '203.0.113.5', null],
      ['ssh_invalid_user', null, '203.0.113.5', 'password'],
      ['ssh_fail', 'root', null, 'password'],
      ['ssh_fail', 'root', null, 'password'],
    ]);
    expect(events.some((e) => e.kind === 'ssh_ok' || e.kind === 'sudo_ok' || e.kind === 'su_ok')).toBe(false);
  });

  it('un intento que deja dos líneas sale una vez (por el PID de su proceso)', () => {
    const journal = [
      // Usuario inexistente que prueba dos contraseñas: dos intentos, sin la línea de «Invalid user».
      '2026-11-03T12:00:00+0100 web-1 sshd-session[300]: Invalid user nadie from 203.0.113.7 port 5000',
      '2026-11-03T12:00:01+0100 web-1 sshd-session[300]: Failed password for invalid user nadie from 203.0.113.7 port 5000 ssh2',
      '2026-11-03T12:00:02+0100 web-1 sshd-session[300]: Failed password for invalid user nadie from 203.0.113.7 port 5000 ssh2',
      // Se corta sin probar ninguna: cuenta una vez.
      '2026-11-03T12:00:03+0100 web-1 sshd-session[301]: Invalid user scan from 203.0.113.8 port 5001',
      // su fallido: la línea de PAM y la de FAILED SU son el mismo intento.
      '2026-11-03T12:00:04+0100 web-1 su[302]: pam_unix(su:auth): authentication failure; logname=bob uid=1001 euid=0 tty= ruser=bob rhost=  user=alice',
      '2026-11-03T12:00:06+0100 web-1 su[302]: FAILED SU (to alice) bob on none',
      // Un su que solo escribe la de PAM: cuenta.
      '2026-11-03T12:00:07+0100 web-1 su[303]: pam_unix(su:auth): authentication failure; logname=eve uid=1002 euid=0 tty= ruser=eve rhost=  user=root',
      '2026-11-03T12:00:08+0100 web-1 sshd-session[304]: Accepted publickey for alice from 192.0.2.5 port 5002 ssh2',
    ].join('\n');
    const { events } = parseAuthLog(run('1793700000', journal), new Date('2026-11-03T13:00:00Z'));
    expect(events.map((e) => [e.at.toISOString().slice(11, 19), e.kind, e.user, e.sourceIp, e.method])).toEqual([
      ['11:00:01', 'ssh_invalid_user', 'nadie', '203.0.113.7', 'password'],
      ['11:00:02', 'ssh_invalid_user', 'nadie', '203.0.113.7', 'password'],
      ['11:00:03', 'ssh_invalid_user', 'scan', '203.0.113.8', null],
      ['11:00:06', 'su_fail', 'bob', null, 'alice'],
      ['11:00:07', 'su_fail', 'eve', null, null],
      ['11:00:08', 'ssh_ok', 'alice', '192.0.2.5', 'publickey'],
    ]);
  });

  it('no sigue un ~/.ssh que es un enlace', () => {
    expect(parseAuthLog(run('1793700000', JOURNAL, true)).keys).toEqual([]);
  });

  it('rechaza una fecha que no es un número', () => {
    expect(() => run('1; rm -rf /')).toThrow();
  });
});

describe('parseAuthTimestamp', () => {
  const now = new Date('2026-01-02T00:00:00Z');

  it('ISO del journal con zona y syslog sin año (del año anterior si sería futuro)', () => {
    expect(parseAuthTimestamp('2026-01-01T23:00:00+0100', now)?.toISOString()).toBe('2026-01-01T22:00:00.000Z');
    expect(parseAuthTimestamp('Jan 1 10:00:00', now)?.toISOString()).toBe('2026-01-01T10:00:00.000Z');
    expect(parseAuthTimestamp('Dec 31 10:00:00', now)?.toISOString()).toBe('2025-12-31T10:00:00.000Z');
    expect(parseAuthTimestamp('ayer', now)).toBeNull();
  });

  it('syslog en la zona del servidor (línea Z)', () => {
    expect(parseAuthTimestamp('Jan 1 10:00:00', now, 60)?.toISOString()).toBe('2026-01-01T09:00:00.000Z');
    const log = parseAuthLog('Z\t-0300\t1767268800\nE\tJan 1 10:00:00\tssh_ok\talice\t192.0.2.5\tpublickey', now);
    expect(log.events[0]!.at.toISOString()).toBe('2026-01-01T13:00:00.000Z');
  });
});

describe('parseAuthLog', () => {
  it('descarta lo que no es una IP, un usuario o un método (aunque venga de otra versión del script)', () => {
    const out = [
      'E\t2026-01-01T10:00:00+0000\tssh_fail\troot\t999.1.1.1\tpassword',
      'E\t2026-01-01T10:00:01+0000\tssh_fail\troot x\t203.0.113.5 port\tpass word',
      'E\t2026-01-01T10:00:02+0000\tssh_fail\troot\t::ffff:203.0.113.5\tpassword',
    ].join('\n');
    expect(parseAuthLog(out).events.map((e) => [e.user, e.sourceIp, e.method])).toEqual([
      ['root', null, 'password'],
      [null, null, null],
      ['root', '::ffff:203.0.113.5', 'password'],
    ]);
  });

  it('sourceIpOf solo deja IPs que acepta inet', () => {
    expect(sourceIpOf('192.0.2.1')).toBe('192.0.2.1');
    expect(sourceIpOf('2001:db8::1')).toBe('2001:db8::1');
    expect(sourceIpOf('fe80::1%eth0')).toBeNull();
    expect(sourceIpOf('256.0.0.1')).toBeNull();
    expect(sourceIpOf('')).toBeNull();
  });
});

import {
  SUDOERS_CAPABILITIES,
  SUDOERS_VERSION,
  requiredSudoersVersion,
  sudoersAllows,
  sudoersCapabilitiesFor,
  sudoersGaps,
} from '@infraward/shared-types';
import { describe, expect, it } from 'vitest';

// La tabla vive en shared-types (sin tests propios); la cubre el worker, que es quien la aplica.
describe('SUDOERS_CAPABILITIES', () => {
  it('es la tabla documentada en DESIGN §14', () => {
    expect(SUDOERS_CAPABILITIES).toEqual({
      helper: expect.objectContaining({ version: 4, roles: ['*'], onMissing: 'outdated' }),
      'docker.save': expect.objectContaining({
        version: 4,
        roles: ['docker-host'],
        onMissing: 'outdated',
      }),
      plesk: expect.objectContaining({ version: 4, roles: ['plesk'], onMissing: 'outdated' }),
      // v5 (QoL-5b): rutas de los proxies; sin ella, una nota (no «desactualizado»).
      proxies: expect.objectContaining({ version: 5, roles: ['*'], onMissing: 'note' }),
      // v6 (sesión 19): paquetes de los procesos; sin ella, otra nota.
      processes: expect.objectContaining({ version: 6, roles: ['*'], onMissing: 'note' }),
      // v7 (QoL-7): autenticación efectiva de sshd; sin ella, otra nota.
      sshd: expect.objectContaining({ version: 7, roles: ['*'], onMissing: 'note' }),
      // v8 (Podman): sin ella no se inventaría nada de Podman: desactualizado.
      podman: expect.objectContaining({ version: 8, roles: ['podman-host'], onMissing: 'outdated' }),
      // v9 (issue #11): accesos y authorized_keys; sin ella, otra nota (sin avisos de accesos).
      authlog: expect.objectContaining({ version: 9, roles: ['*'], onMissing: 'note' }),
    });
    expect(SUDOERS_VERSION).toBe(9);
    // Ninguna capacidad pide una versión que el script todavía no instala.
    for (const c of Object.values(SUDOERS_CAPABILITIES))
      expect(c.version).toBeLessThanOrEqual(SUDOERS_VERSION);
  });

  it('capacidades por roles: el ayudante, en cualquier servidor', () => {
    expect(sudoersCapabilitiesFor([])).toEqual(['helper', 'proxies', 'processes', 'sshd', 'authlog']);
    expect(sudoersCapabilitiesFor(['proxmox-node'])).toEqual(['helper', 'proxies', 'processes', 'sshd', 'authlog']);
    expect(sudoersCapabilitiesFor(['docker-host'])).toEqual([
      'helper',
      'docker.save',
      'proxies',
      'processes',
      'sshd',
      'authlog',
    ]);
    expect(sudoersCapabilitiesFor(['podman-host'])).toEqual([
      'helper',
      'podman',
      'proxies',
      'processes',
      'sshd',
      'authlog',
    ]);
    expect(sudoersCapabilitiesFor(['plesk', 'web'])).toEqual([
      'helper',
      'plesk',
      'proxies',
      'processes',
      'sshd',
      'authlog',
    ]);
  });

  it('versión exigida: la v4 en cualquier servidor (la v5 solo añade una nota)', () => {
    expect(requiredSudoersVersion([])).toBe(4);
    expect(requiredSudoersVersion(['proxmox-node'])).toBe(4);
    expect(requiredSudoersVersion(['docker-host', 'plesk'])).toBe(4);
    expect(requiredSudoersVersion(['podman-host'])).toBe(8);
  });

  it('Podman (v8): desactualizado con la v7; con la v8, nada pendiente', () => {
    expect(sudoersGaps(['podman-host'], 7).outdated).toEqual(['podman']);
    expect(sudoersGaps(['podman-host', 'docker-host'], 8)).toEqual({
      outdated: [],
      notes: [expect.stringContaining('requires sudoers v9')],
    });
    expect(sudoersGaps(['podman-host', 'docker-host'], 9)).toEqual({ outdated: [], notes: [] });
    expect(sudoersAllows('podman', 7)).toBe(false);
    expect(sudoersAllows('podman', 8)).toBe(true);
    expect(sudoersAllows('podman', 7, 'pct')).toBe(true);
  });

  it('sudoersAllows: por versión, y siempre por pct exec (root en el CT)', () => {
    expect(sudoersAllows('docker.save', 3)).toBe(false);
    expect(sudoersAllows('docker.save', 4)).toBe(true);
    expect(sudoersAllows('helper', 3)).toBe(false);
    expect(sudoersAllows('plesk', null)).toBe(false);
    expect(sudoersAllows('plesk', null, 'pct')).toBe(true);
  });

  it.each([
    // roles, versión, capacidades `outdated` que faltan
    [[], 3, ['helper']],
    [['docker-host'], 2, ['helper', 'docker.save']],
    [['plesk'], 3, ['helper', 'plesk']],
    [['docker-host', 'plesk'], 4, []],
    [['proxmox-node'], 4, []],
  ] as const)('gaps(%j, v%i)', (roles, version, outdated) => {
    const gaps = sudoersGaps(roles, version);
    expect(gaps.outdated).toEqual(outdated);
    expect(gaps.notes).toEqual([
      'Nginx, Nginx Proxy Manager, Traefik and Caddy routes (which service serves each domain): requires sudoers v5. Re-run the enrollment script to update it',
      'Which packages the running and listening processes use (vulnerability priority): requires sudoers v6. Re-run the enrollment script to update it',
      'Whether sshd allows root or password login (effective sshd configuration): requires sudoers v7. Re-run the enrollment script to update it',
      'SSH, sudo and su access, and changes in authorized_keys (access alerts): requires sudoers v9. Re-run the enrollment script to update it',
    ]);
  });

  it('con la v5, las notas de la v6, la v7 y la v9; con la v7, la de la v9; con la v9, nada', () => {
    expect(sudoersGaps(['docker-host', 'plesk'], 5)).toEqual({
      outdated: [],
      notes: [
        expect.stringContaining('requires sudoers v6'),
        expect.stringContaining('requires sudoers v7'),
        expect.stringContaining('requires sudoers v9'),
      ],
    });
    expect(sudoersGaps(['docker-host', 'plesk'], 6)).toEqual({
      outdated: [],
      notes: [expect.stringContaining('requires sudoers v7'), expect.stringContaining('requires sudoers v9')],
    });
    expect(sudoersGaps(['docker-host', 'plesk'], 7)).toEqual({
      outdated: [],
      notes: [expect.stringContaining('requires sudoers v9')],
    });
    expect(sudoersGaps(['docker-host', 'plesk'], 9)).toEqual({ outdated: [], notes: [] });
  });
});

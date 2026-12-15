import { parseModifiedIds, parseOsvAdvisory } from './osv.js';
import {
  indexPackages,
  isTransientFeedError,
  matchAdvisory,
  passesFilter,
  type InstalledPackage,
} from './cve-watcher.js';
import { DEFAULT_CVE_WATCH_SETTINGS } from '@infraward/shared-types';

const UBUNTU_KERNEL = {
  id: 'UBUNTU-CVE-2026-98432',
  modified: '2026-11-03T10:00:00Z',
  upstream: ['CVE-2026-98432'],
  summary: 'linux vulnerability',
  severity: [
    { type: 'Ubuntu', score: 'high' },
    { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  ],
  affected: [
    {
      package: { ecosystem: 'Ubuntu:24.04:LTS', name: 'linux' },
      ranges: [
        {
          type: 'ECOSYSTEM',
          events: [{ introduced: '0' }, { fixed: '6.8.0-50.50' }],
        },
      ],
    },
    {
      package: { ecosystem: 'Ubuntu:22.04:LTS', name: 'linux' },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }],
    },
  ],
};

const pkg = (over: Partial<InstalledPackage> = {}): InstalledPackage => ({
  assetId: 'a1',
  assetName: 'web-1',
  assetType: 'server',
  name: 'linux-image-6.8.0-45-generic',
  srcName: 'linux-signed',
  version: '6.8.0-45.45',
  ecosystem: 'deb',
  osvEcosystem: 'Ubuntu:24.04',
  ...over,
});

describe('parseModifiedIds', () => {
  const csv = [
    '2026-11-03T10:00:00Z,UBUNTU-CVE-2026-98432',
    '2026-11-02T09:00:00Z,UBUNTU-CVE-2026-11111',
    'basura',
    '2026-11-01T09:00:00Z,../../etc/passwd',
  ].join('\n');

  it('solo lo posterior al cursor y sin ids raros; sin cursor, lo más reciente', () => {
    expect(
      parseModifiedIds(csv, new Date('2026-11-02T12:00:00Z'), 10).map(
        (e) => e.id,
      ),
    ).toEqual(['UBUNTU-CVE-2026-98432']);
    expect(parseModifiedIds(csv, null, 1).map((e) => e.id)).toEqual([
      'UBUNTU-CVE-2026-98432',
    ]);
  });

  it('acepta los ids de Rocky y AlmaLinux, que llevan dos puntos', () => {
    const rocky =
      '2026-12-12T18:30:02.49638092Z,RLSA-2026:113668\n2026-12-12T11:00:02.6Z,ALSA-2026:112622';
    expect(parseModifiedIds(rocky, null, 10).map((e) => e.id)).toEqual([
      'ALSA-2026:112622',
      'RLSA-2026:113668',
    ]);
  });

  it('de más antiguo a más nuevo y como mucho max: con más avisos que el tope no se salta ninguno', () => {
    const many = Array.from(
      { length: 5 },
      (_, i) => `2026-11-0${i + 1}T00:00:00Z,A-${i}`,
    )
      .reverse()
      .join('\n');
    const first = parseModifiedIds(many, new Date('2026-10-01T00:00:00Z'), 2);
    expect(first.map((e) => e.id)).toEqual(['A-0', 'A-1']);
    // El cursor avanza hasta lo procesado; la siguiente pasada sigue desde ahí.
    expect(
      parseModifiedIds(many, first.at(-1)!.modified, 2).map((e) => e.id),
    ).toEqual(['A-2', 'A-3']);
  });

  it('no parte un grupo con la misma fecha (el cursor se saltaría el resto)', () => {
    const same = [
      '2026-11-02T00:00:00Z,B-2',
      '2026-11-02T00:00:00Z,B-1',
      '2026-11-01T00:00:00Z,A-1',
    ].join('\n');
    const after = new Date('2026-10-01T00:00:00Z');
    expect(parseModifiedIds(same, after, 2).map((e) => e.id)).toEqual(['A-1']);
    // Si el primer grupo ya no cabe, va entero.
    expect(
      parseModifiedIds(same, new Date('2026-11-01T00:00:00Z'), 1).map(
        (e) => e.id,
      ),
    ).toEqual(['B-1', 'B-2']);
  });
});

describe('parseOsvAdvisory', () => {
  it('CVE de su id o alias, prioridad de Ubuntu y tramos de ECOSYSTEM', () => {
    const a = parseOsvAdvisory(UBUNTU_KERNEL)!;
    expect(a.cves).toEqual(['CVE-2026-98432']);
    expect(a.severity).toBe('HIGH');
    expect(a.affected[0]).toEqual({
      ecosystem: 'Ubuntu:24.04:LTS',
      name: 'linux',
      ranges: [{ introduced: '0', fixed: '6.8.0-50.50', lastAffected: null }],
      versions: [],
    });
    expect(a.affected[1]!.ranges).toEqual([{ introduced: '0' }]);
  });

  it('retirado, sin CVE o sin rangos: nada', () => {
    expect(
      parseOsvAdvisory({ ...UBUNTU_KERNEL, withdrawn: '2026-11-03' }),
    ).toBeNull();
    expect(
      parseOsvAdvisory({ ...UBUNTU_KERNEL, id: 'DSA-1', upstream: [] }),
    ).toBeNull();
    expect(parseOsvAdvisory({ ...UBUNTU_KERNEL, affected: [] })).toBeNull();
    expect(parseOsvAdvisory('x')).toBeNull();
  });
});

describe('matchAdvisory', () => {
  const advisory = parseOsvAdvisory(UBUNTU_KERNEL)!;

  it('el kernel de Ubuntu (origen linux-signed) en la versión afectada', () => {
    expect(matchAdvisory(advisory, indexPackages([pkg()]))).toEqual([
      { pkg: pkg(), cve: 'CVE-2026-98432', fixedVersion: '6.8.0-50.50' },
    ]);
  });

  it('ya corregido, otra distro u otro paquete: no', () => {
    expect(
      matchAdvisory(advisory, indexPackages([pkg({ version: '6.8.0-50.50' })])),
    ).toEqual([]);
    expect(
      matchAdvisory(
        advisory,
        indexPackages([pkg({ osvEcosystem: 'Debian:12' })]),
      ),
    ).toEqual([]);
    expect(
      matchAdvisory(
        advisory,
        indexPackages([pkg({ name: 'openssl', srcName: null })]),
      ),
    ).toEqual([]);
  });

  it('un paquete que casa por nombre y por origen sale una vez; los demás no se miran', () => {
    const kernel = pkg({ name: 'linux', srcName: 'linux-signed' });
    const other = pkg({ assetId: 'b', name: 'openssl', srcName: 'openssl' });
    const index = indexPackages([kernel, other]);
    expect(index.get('linux')).toEqual([kernel]);
    expect(index.get('linux-signed')).toEqual([kernel]);
    expect(matchAdvisory(advisory, index).map((m) => m.pkg)).toEqual([kernel]);
  });

  it('sin arreglo todavía: todas las versiones afectadas', () => {
    const [m] = matchAdvisory(
      advisory,
      indexPackages([
        pkg({ osvEcosystem: 'Ubuntu:22.04', version: '5.15.0-1.1' }),
      ]),
    );
    expect(m?.fixedVersion).toBeNull();
  });
});

describe('passesFilter', () => {
  const settings = DEFAULT_CVE_WATCH_SETTINGS;

  it('por severidad mínima; KEV siempre; sin severidad solo si se pide', () => {
    expect(passesFilter(settings, 'HIGH', false)).toBe(true);
    expect(passesFilter(settings, 'MEDIUM', false)).toBe(false);
    expect(passesFilter(settings, 'LOW', true)).toBe(true);
    expect(passesFilter(settings, null, false)).toBe(false);
    expect(
      passesFilter({ ...settings, includeUnrated: true }, null, false),
    ).toBe(true);
    expect(
      passesFilter({ ...settings, kevOnly: true }, 'CRITICAL', false),
    ).toBe(false);
  });
});

describe('isTransientFeedError', () => {
  it('red, tiempo, 5xx, 429 y 408 se reintentan; 404 o demasiado grande, no', () => {
    for (const m of [
      'HTTP 503',
      'HTTP 429',
      'HTTP 408',
      'sin respuesta en 120 s',
      'could not connect',
      'download interrupted',
    ])
      expect(isTransientFeedError(m), m).toBe(true);
    for (const m of ['HTTP 404', 'HTTP 403', 'response too large'])
      expect(isTransientFeedError(m), m).toBe(false);
  });
});

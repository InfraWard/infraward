/**
 * Comparación de versiones de paquetes de distribución (issue #5): dpkg (Debian, Ubuntu), rpm
 * (Rocky, AlmaLinux, RHEL…) y apk (Alpine). **Solo** para «¿estoy afectado?» y los avisos
 * tempranos, que se presentan como posibles y sin confirmar: qué es vulnerable lo sigue decidiendo
 * Trivy (DESIGN §9).
 */

/** Familias de versiones que se saben comparar. */
export const VERSION_SCHEMES = ['deb', 'rpm', 'apk'] as const;
export type VersionScheme = (typeof VERSION_SCHEMES)[number];

/** Esquema según el tipo del purl del paquete (`deb`, `rpm`, `apk`); null si no se sabe comparar. */
export function versionScheme(ecosystem: string): VersionScheme | null {
  return (VERSION_SCHEMES as readonly string[]).includes(ecosystem)
    ? (ecosystem as VersionScheme)
    : null;
}

/** <0, 0 o >0 como `a` sea anterior, igual o posterior a `b`. */
export function compareVersions(scheme: VersionScheme, a: string, b: string): number {
  if (scheme === 'deb') return compareDeb(a, b);
  if (scheme === 'rpm') return compareRpm(a, b);
  return compareApk(a, b);
}

// --- dpkg (deb-version(7)) ---

function splitEvr(version: string, revisionSep: string): [number, string, string] {
  let rest = version.trim();
  let epoch = 0;
  const colon = rest.indexOf(':');
  if (colon > 0 && /^\d+$/.test(rest.slice(0, colon))) {
    epoch = Number(rest.slice(0, colon));
    rest = rest.slice(colon + 1);
  }
  const dash = rest.lastIndexOf(revisionSep);
  if (dash < 0) return [epoch, rest, ''];
  return [epoch, rest.slice(0, dash), rest.slice(dash + 1)];
}

/** Orden de un carácter en dpkg: `~` antes que el final, letras antes que el resto. */
function debOrder(c: string | undefined): number {
  if (c === undefined) return 0;
  if (c === '~') return -1;
  if (/[A-Za-z]/.test(c)) return c.charCodeAt(0);
  return c.charCodeAt(0) + 256;
}

function debPart(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    // Tramo no numérico.
    while ((i < a.length && !isDigit(a[i])) || (j < b.length && !isDigit(b[j]))) {
      const x = i < a.length && !isDigit(a[i]) ? a[i] : undefined;
      const y = j < b.length && !isDigit(b[j]) ? b[j] : undefined;
      const diff = debOrder(x) - debOrder(y);
      if (diff !== 0) return diff;
      if (x !== undefined) i++;
      if (y !== undefined) j++;
    }
    // Tramo numérico.
    let x = '';
    let y = '';
    while (i < a.length && isDigit(a[i])) x += a[i++];
    while (j < b.length && isDigit(b[j])) y += b[j++];
    const diff = compareDigits(x, y);
    if (diff !== 0) return diff;
  }
  return 0;
}

export function compareDeb(a: string, b: string): number {
  const [ea, va, ra] = splitEvr(a, '-');
  const [eb, vb, rb] = splitEvr(b, '-');
  if (ea !== eb) return ea - eb;
  return debPart(va, vb) || debPart(ra, rb);
}

// --- rpm (rpmvercmp) ---

function isAlnum(c: string | undefined): boolean {
  return c !== undefined && /[A-Za-z0-9]/.test(c);
}

function rpmPart(a: string, b: string): number {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  for (;;) {
    while (i < a.length && !isAlnum(a[i]) && a[i] !== '~' && a[i] !== '^') i++;
    while (j < b.length && !isAlnum(b[j]) && b[j] !== '~' && b[j] !== '^') j++;
    // `~` va antes que todo, también que el final.
    if (a[i] === '~' || b[j] === '~') {
      if (a[i] !== '~') return 1;
      if (b[j] !== '~') return -1;
      i++;
      j++;
      continue;
    }
    // `^` va después del final pero antes que cualquier otro tramo.
    if (a[i] === '^' || b[j] === '^') {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== '^') return 1;
      if (b[j] !== '^') return -1;
      i++;
      j++;
      continue;
    }
    if (i >= a.length || j >= b.length) break;
    const numeric = isDigit(a[i]);
    const take = (s: string, k: number): [string, number] => {
      let out = '';
      while (k < s.length && (numeric ? isDigit(s[k]) : /[A-Za-z]/.test(s[k]))) out += s[k++];
      return [out, k];
    };
    const [x, ni] = take(a, i);
    const [y, nj] = take(b, j);
    i = ni;
    j = nj;
    // Un tramo numérico es posterior a uno alfabético.
    if (y === '') return numeric ? 1 : -1;
    const diff = numeric ? compareDigits(x, y) : x < y ? -1 : x > y ? 1 : 0;
    if (diff !== 0) return diff;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

export function compareRpm(a: string, b: string): number {
  const [ea, va, ra] = splitEvr(a, '-');
  const [eb, vb, rb] = splitEvr(b, '-');
  if (ea !== eb) return ea - eb;
  const v = rpmPart(va, vb);
  if (v !== 0) return v;
  // Sin release en uno de los dos (p. ej. un rango del aviso): solo cuenta la versión.
  if (!ra || !rb) return 0;
  return rpmPart(ra, rb);
}

// --- apk (apk-tools) ---

const APK_SUFFIXES = ['alpha', 'beta', 'pre', 'rc', '', 'cvs', 'svn', 'git', 'hg', 'p'];
const APK = /^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:-r(\d+))?$/;

interface ApkVersion {
  numbers: string[];
  letter: string;
  suffixes: [number, string][];
  release: number;
}

function parseApk(version: string): ApkVersion | null {
  const m = APK.exec(version.trim());
  if (!m) return null;
  const suffixes = [...(m[3] ?? '').matchAll(/_([a-z]+)(\d*)/g)].map(
    (s) => [APK_SUFFIXES.indexOf(s[1]), s[2]] as [number, string],
  );
  return {
    numbers: m[1].split('.'),
    letter: m[2] ?? '',
    suffixes,
    release: Number(m[4] ?? 0),
  };
}

export function compareApk(a: string, b: string): number {
  const x = parseApk(a);
  const y = parseApk(b);
  // Una versión que no sigue el formato de apk: el orden de dpkg es una aproximación razonable.
  if (!x || !y) return compareDeb(a, b);
  for (let k = 0; k < Math.max(x.numbers.length, y.numbers.length); k++) {
    const p = x.numbers[k];
    const q = y.numbers[k];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    // Tras el primer número, con cero delante se compara como texto (como apk).
    const diff =
      k > 0 && (p.startsWith('0') || q.startsWith('0'))
        ? p < q ? -1 : p > q ? 1 : 0
        : compareDigits(p, q);
    if (diff !== 0) return diff;
  }
  if (x.letter !== y.letter) return x.letter < y.letter ? -1 : 1;
  const none: [number, string] = [APK_SUFFIXES.indexOf(''), ''];
  for (let k = 0; k < Math.max(x.suffixes.length, y.suffixes.length); k++) {
    const [ps, pn] = x.suffixes[k] ?? none;
    const [qs, qn] = y.suffixes[k] ?? none;
    if (ps !== qs) return ps - qs;
    const diff = compareDigits(pn, qn);
    if (diff !== 0) return diff;
  }
  return x.release - y.release;
}

// --- rangos ---

/** Tramo de versiones afectadas, como los eventos de OSV (`introduced`, `fixed`, `last_affected`). */
export interface VersionRange {
  /** Primera afectada; vacío o `0` = desde siempre. */
  introduced?: string | null;
  /** Primera ya corregida (no afectada). */
  fixed?: string | null;
  /** Última afectada (si no hay `fixed`). */
  lastAffected?: string | null;
}

/** Si `version` cae en el tramo. Sin `fixed` ni `lastAffected`, todo lo posterior a `introduced`. */
export function inRange(scheme: VersionScheme, version: string, range: VersionRange): boolean {
  const cmp = (a: string, b: string) => compareVersions(scheme, a, b);
  const introduced = range.introduced?.trim();
  if (introduced && introduced !== '0' && cmp(version, introduced) < 0) return false;
  const fixed = range.fixed?.trim();
  if (fixed) return cmp(version, fixed) < 0;
  const last = range.lastAffected?.trim();
  if (last) return cmp(version, last) <= 0;
  return true;
}

function isDigit(c: string | undefined): boolean {
  return c !== undefined && c >= '0' && c <= '9';
}

/** Compara dos tiras de dígitos como números de cualquier longitud (vacío = 0). */
function compareDigits(a: string, b: string): number {
  const x = a.replace(/^0+/, '');
  const y = b.replace(/^0+/, '');
  if (x.length !== y.length) return x.length - y.length;
  return x < y ? -1 : x > y ? 1 : 0;
}

import type { VersionRange } from '@infraward/domain';
import type { Severity } from '@infraward/shared-types';

/**
 * Avisos de OSV (https://ossf.github.io/osv-schema/) de las distros (issue #5): Debian, Ubuntu,
 * Alpine, Rocky y AlmaLinux publican en el bucket de OSV una carpeta por ecosistema con
 * `modified_id.csv` (`<fecha ISO>,<id>` por línea, de más a menos reciente; no se confía en el orden) y un `<id>.json` por
 * aviso. Puro: la descarga la hace `CveWatcher`.
 */

/** Carpeta del bucket de cada ecosistema (`Ubuntu:24.04` → `Ubuntu`). */
export function osvDirectory(ecosystem: string): string {
  return ecosystem.split(':')[0]!;
}

export interface ModifiedEntry {
  modified: Date;
  id: string;
}

/** Ids de OSV: `DEBIAN-CVE-…`, `UBUNTU-CVE-…`, `ALPINE-…` y, con dos puntos, `RLSA-2026:1234`/`ALSA-…`. */
const ID = /^[A-Za-z0-9._:-]{1,128}$/;

/**
 * Entradas de `modified_id.csv` posteriores a `after`, **de la más antigua a la más reciente** y
 * como mucho `max`: lo que no cabe se lee en la pasada siguiente (el cursor avanza hasta lo
 * procesado). No corta un grupo de entradas con la misma fecha (el cursor, que es una fecha, se
 * saltaría las que quedaran fuera); si el primer grupo ya pasa de `max`, va entero.
 * Sin `after` (primera pasada), las `max` más recientes. Las líneas que no se entienden se saltan.
 */
export function parseModifiedIds(
  text: string,
  after: Date | null,
  max: number,
): ModifiedEntry[] {
  const out: ModifiedEntry[] = [];
  for (const line of text.split('\n')) {
    const [stamp, id] = line.trim().split(',');
    if (!stamp || !id || !ID.test(id)) continue;
    const modified = new Date(stamp);
    if (Number.isNaN(modified.getTime())) continue;
    if (after && modified <= after) continue;
    out.push({ modified, id });
  }
  out.sort((a, b) => a.modified.getTime() - b.modified.getTime() || a.id.localeCompare(b.id));
  if (!after) return out.slice(Math.max(0, out.length - max));
  if (out.length <= max) return out;
  const cut = out[max]!.modified.getTime();
  let end = max;
  while (end > 0 && out[end - 1]!.modified.getTime() === cut) end--;
  if (end === 0) while (end < out.length && out[end]!.modified.getTime() === cut) end++;
  return out.slice(0, end);
}

export interface OsvAffected {
  /** `Ubuntu:24.04:LTS`, `Debian:12`, `Alpine:v3.20`… */
  ecosystem: string;
  /** Paquete de origen de la distro (minúsculas). */
  name: string;
  ranges: VersionRange[];
  /** Versiones afectadas enumeradas (algunos avisos solo dan esto). */
  versions: string[];
}

export interface OsvAdvisory {
  id: string;
  /** CVE del aviso (de su id o de sus alias). */
  cves: string[];
  summary: string | null;
  severity: Severity | null;
  affected: OsvAffected[];
}

const CVE = /CVE-\d{4}-\d{4,}/g;

const SEVERITY_WORDS: Record<string, Severity> = {
  negligible: 'LOW',
  low: 'LOW',
  medium: 'MEDIUM',
  moderate: 'MEDIUM',
  high: 'HIGH',
  important: 'HIGH',
  critical: 'CRITICAL',
};

/** null si el JSON no es un aviso de OSV utilizable. */
export function parseOsvAdvisory(raw: unknown): OsvAdvisory | null {
  const doc = obj(raw);
  const id = str(doc?.id);
  if (!doc || !id || doc.withdrawn) return null;
  const refs = [id, ...strings(doc.aliases), ...strings(doc.upstream), ...strings(doc.related)];
  const cves = [...new Set(refs.flatMap((r) => r.match(CVE) ?? []))];
  if (cves.length === 0) return null;
  const affected: OsvAffected[] = [];
  for (const a of Array.isArray(doc.affected) ? doc.affected : []) {
    const entry = obj(a);
    const pkg = obj(entry?.package);
    const ecosystem = str(pkg?.ecosystem);
    const name = str(pkg?.name)?.toLowerCase();
    if (!entry || !ecosystem || !name) continue;
    const ranges = (Array.isArray(entry.ranges) ? entry.ranges : [])
      .map(obj)
      .filter((r) => r?.type === 'ECOSYSTEM')
      .flatMap((r) => rangesOf(r!.events));
    const versions = strings(entry.versions);
    if (ranges.length || versions.length) affected.push({ ecosystem, name, ranges, versions });
  }
  if (affected.length === 0) return null;
  const summary = (str(doc.summary) ?? str(doc.details))?.slice(0, 500) ?? null;
  return { id, cves, summary, severity: severityOf(doc), affected };
}

/** Eventos de OSV (`introduced`, `fixed`, `last_affected`) en tramos, en orden. */
function rangesOf(events: unknown): VersionRange[] {
  const out: VersionRange[] = [];
  let open: VersionRange | null = null;
  for (const e of Array.isArray(events) ? events : []) {
    const ev = obj(e);
    if (!ev) continue;
    const introduced = str(ev.introduced);
    if (introduced !== null) {
      if (open) out.push(open);
      open = { introduced };
      continue;
    }
    const fixed = str(ev.fixed);
    const last = str(ev.last_affected);
    if (fixed !== null || last !== null) {
      out.push({ ...(open ?? { introduced: '0' }), fixed, lastAffected: last });
      open = null;
    }
  }
  if (open) out.push(open);
  return out;
}

/** Prioridad de la distro (Ubuntu) o severidad declarada; null si el aviso no trae ninguna. */
function severityOf(doc: Record<string, unknown>): Severity | null {
  for (const s of Array.isArray(doc.severity) ? doc.severity : []) {
    const entry = obj(s);
    const word = SEVERITY_WORDS[str(entry?.score)?.toLowerCase() ?? ''];
    if (word) return word;
  }
  const specific = obj(doc.database_specific);
  return SEVERITY_WORDS[str(specific?.severity)?.toLowerCase() ?? ''] ?? null;
}

function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

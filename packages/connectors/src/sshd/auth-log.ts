import { isIP } from 'node:net';
import {
  AUTH_EVENT_KINDS,
  type AuthEventKind,
  type AuthKeyFingerprint,
} from '@infraward/shared-types';

/**
 * Accesos al servidor desde la última recolección (sudoers v9, issue #11; DESIGN §19). Se ejecuta
 * EN EL SERVIDOR como root (`sh -c AUTH_LOG_SCRIPT sh <epoch>`): lee el journal de `sshd`, `sudo`
 * y `su` desde `<epoch>` (o, sin journal, el final de `/var/log/auth.log` o `/var/log/secure`) y
 * **solo** deja salir líneas normalizadas, separadas por tabuladores:
 *
 * - `E  <fecha>  <tipo>  <usuario>  <IP de origen>  <método>`: un acceso o intento. El método es
 *   el de SSH (`publickey`, `password`…) o, en `su`, el usuario al que se cambia. Nunca el comando
 *   de `sudo`, el entorno ni el resto de la línea.
 * - `K  <usuario>  <huella>`: huella (`ssh-keygen -lf`) de cada clave de los `authorized_keys`
 *   de cada usuario; nunca la clave ni su comentario. Solo de un `~/.ssh` que no sea un enlace y
 *   cuyo dueño sea el usuario (como root, no sigue enlaces que pongan otros).
 * - `Z  <±hhmm>  <epoch>`: zona del servidor (`date +%z`), para las fechas de syslog, que no la
 *   llevan, y su reloj (`date +%s`), para el siguiente cursor (el del worker puede no coincidir).
 *
 * El nombre de usuario de un intento fallido lo elige quien se conecta y sshd lo escribe tal
 * cual (con espacios): por eso cada patrón va anclado al principio del mensaje y la IP y el
 * puerto se leen desde el final (`… from <ip> port <n> ssh2`), nunca de en medio.
 *
 * Un intento sale **una** vez aunque deje dos líneas. Con un usuario inexistente, sshd escribe
 * `Invalid user` al conectar y `Failed … for invalid user` en cada contraseña: la primera solo
 * sale (al final) si esa conexión, por su PID, no llegó a probar ninguna. Un `su` fallido deja la
 * línea de PAM y `FAILED SU`: la de PAM, solo si no hay `FAILED SU` del mismo PID (hay `su` que
 * no la escriben).
 *
 * Con topes: 20 s de journal, las últimas 20000 líneas de los ficheros, 5000 eventos y 2000
 * huellas. Solo lee: nunca cambia nada. El ayudante (`ansible/enroll/enroll.sh.tmpl`) lo lleva
 * tal cual (un test lo compara). Sin comillas simples dentro del awk ni `{{`, `{%`, `{#` o `${`.
 */
export const AUTH_LOG_SCRIPT = String.raw`LC_ALL=C
export LC_ALL
since=$1
case "$since" in ""|*[!0-9]*) exit 64 ;; esac
printf 'Z\t%s\t%s\n' "$(date +%z 2>/dev/null)" "$(date +%s 2>/dev/null)"
T=
command -v timeout >/dev/null 2>&1 && T="timeout 20"
if command -v journalctl >/dev/null 2>&1 && journalctl -q -n 1 >/dev/null 2>&1; then
  $T journalctl -q --no-pager -o short-iso --since "@$since" _COMM=sshd _COMM=sshd-session _COMM=sudo _COMM=su 2>/dev/null
else
  for f in /var/log/auth.log /var/log/secure; do
    [ -r "$f" ] && tail -n 20000 "$f"
  done
fi | awk '
function clean(s, re) {
  s = substr(s, 1, 64)
  if (s ~ re) return s
  return "?"
}
function tailfrom(re,    t) {
  if (!match(msg, re)) return 0
  head = substr(msg, 1, RSTART - 1)
  split(substr(msg, RSTART + 1), t, " ")
  ip = t[2]
  return 1
}
{
  if ($1 ~ /^[0-9][0-9][0-9][0-9]-/) { ts = $1; p = 3 } else { ts = $1 " " $2 " " $3; p = 5 }
  proc = $p
  pid = ""
  if (match(proc, /\[[0-9]+\]/)) pid = substr(proc, RSTART + 1, RLENGTH - 2)
  sub(/\[.*/, "", proc)
  sub(/:$/, "", proc)
  msg = ""
  for (i = p + 1; i <= NF; i++) msg = msg " " $i
  kind = ""; user = ""; ip = ""; method = ""; head = ""; hold = ""; done = ""
  if (proc == "sshd" || proc == "sshd-session") {
    if (msg ~ /^ Accepted [^ ]+ for [^ ]+ from [^ ]+ port [0-9]+ ssh2(: .*)?$/) {
      split(msg, a, " ")
      kind = "ssh_ok"; method = a[2]; user = a[4]; ip = a[6]
    } else if (msg ~ /^ Failed [^ ]+ for invalid user / && tailfrom(" from [^ ]+ port [0-9]+ ssh2$")) {
      split(head, a, " ")
      kind = "ssh_invalid_user"; method = a[2]
      user = substr(head, length(" Failed " a[2] " for invalid user ") + 1)
      done = "ssh " pid
    } else if (msg ~ /^ Failed [^ ]+ for [^ ]+ from [^ ]+ port [0-9]+ ssh2$/) {
      split(msg, a, " ")
      kind = "ssh_fail"; method = a[2]; user = a[4]; ip = a[6]
    } else if (msg ~ /^ Invalid user / && tailfrom(" from [^ ]+ port [0-9]+$")) {
      kind = "ssh_invalid_user"
      user = substr(head, length(" Invalid user ") + 1)
      hold = "ssh " pid
    }
  } else if (proc == "sudo") {
    if (msg ~ /^ [^ ]+ : ([0-9]+ incorrect password attempts?|user NOT in sudoers|command not allowed|a password is required) ;/) kind = "sudo_fail"
    else if (msg ~ /^ [^ ]+ : (TTY|PWD)=/ && msg ~ / ; COMMAND=/) kind = "sudo_ok"
    if (kind != "") { split(msg, a, " "); user = a[1] }
  } else if (proc == "su") {
    if (msg ~ /^ pam_unix\(su(-l)?:session\): session opened for user [^ ]+ by [^ ]+$/) {
      split(msg, a, " ")
      kind = "su_ok"; method = a[6]; user = a[8]
      sub(/\(.*/, "", method)
      sub(/\(.*/, "", user)
    } else if (msg ~ /^ FAILED SU \(to [^)]+\) [^ ]+/) {
      split(msg, a, " ")
      kind = "su_fail"; method = a[4]; user = a[5]
      sub(/\)$/, "", method)
      done = "su " pid
    } else if (msg ~ /^ pam_unix\(su(-l)?:auth\): authentication failure;/ && match(msg, / ruser=[^ ]+/)) {
      kind = "su_fail"; user = substr(msg, RSTART + 7, RLENGTH - 7)
      hold = "su " pid
    }
  }
  if (kind == "") next
  line = "E\t" ts "\t" kind "\t" clean(user, "^[A-Za-z0-9._@-]+$") "\t" clean(ip, "^[0-9A-Fa-f:.]+$") "\t" clean(method, "^[A-Za-z0-9/._@-]+$")
  if (pid != "" && done != "" && (done in held)) delete held[done]
  if (pid != "" && hold != "") {
    if (hold in held) print held[hold]
    held[hold] = line
    order[++n] = hold
    next
  }
  print line
}
END {
  for (i = 1; i <= n; i++) if (order[i] in held) { print held[order[i]]; delete held[order[i]] }
}' | head -n 5000
if command -v ssh-keygen >/dev/null 2>&1; then
  getent passwd 2>/dev/null || cat /etc/passwd
fi | while IFS=: read -r u x uid gid gecos home shell; do
  d="$home/.ssh"
  [ -d "$d" ] && [ ! -L "$d" ] || continue
  [ "$(stat -c %u "$d" 2>/dev/null)" = "$uid" ] || continue
  for f in "$d/authorized_keys" "$d/authorized_keys2"; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    ssh-keygen -lf "$f" 2>/dev/null | awk -v u="$u" '$2 ~ /^SHA256:/ { print "K\t" u "\t" $2 }'
  done
done | head -n 2000
`;

/** Acceso o intento leído del servidor (antes de guardarlo). */
export interface ParsedAuthEvent {
  at: Date;
  kind: AuthEventKind;
  user: string | null;
  sourceIp: string | null;
  method: string | null;
}

export interface ParsedAuthLog {
  events: ParsedAuthEvent[];
  keys: AuthKeyFingerprint[];
  /** Hora del servidor al leer (línea `Z`); null si no la dio. */
  serverNow?: Date | null;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const KINDS = new Set<string>(AUTH_EVENT_KINDS);
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const USER = /^[A-Za-z0-9._@-]{1,64}$/;
const METHOD = /^[A-Za-z0-9/._@-]{1,64}$/;

/**
 * Fecha de una línea: la ISO del journal (`2026-11-03T10:00:00+0100`) o la de syslog sin año
 * (`Nov 3 10:00:00`, en la zona del servidor que da la línea `Z`; sin ella, UTC). En syslog, una
 * fecha más de un día en el futuro es del año anterior.
 */
export function parseAuthTimestamp(
  text: string,
  now: Date,
  /** Zona del servidor en minutos (de la línea `Z`); sin ella, syslog se lee como UTC. */
  offsetMinutes = 0,
): Date | null {
  const iso = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2}):?(\d{2})$/.exec(text);
  if (iso) {
    const d = new Date(`${iso[1]}${iso[2]}:${iso[3]}`);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const sys = /^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})$/.exec(text);
  if (!sys) return null;
  const month = MONTHS.indexOf(sys[1]);
  if (month < 0) return null;
  const at = (year: number) =>
    new Date(
      Date.UTC(year, month, Number(sys[2]), Number(sys[3]), Number(sys[4]), Number(sys[5])) -
        offsetMinutes * 60_000,
    );
  let d = at(now.getUTCFullYear());
  if (d.getTime() > now.getTime() + 86_400_000) d = at(now.getUTCFullYear() - 1);
  return d;
}

/** `+0100` → 60; null si no es una zona. */
function parseOffset(text: string | undefined): number | null {
  const m = /^([+-])(\d{2})(\d{2})$/.exec(text ?? '');
  if (!m) return null;
  const minutes = Number(m[2]) * 60 + Number(m[3]);
  return minutes > 14 * 60 ? null : (m[1] === '-' ? -minutes : minutes);
}

/**
 * IP de origen solo si de verdad es una IP (la guarda PostgreSQL como `inet`: una que no lo sea
 * tumbaría el lote entero). Sin zona de IPv6 (`%eth0`), que `inet` no admite.
 */
export function sourceIpOf(text: string | null): string | null {
  if (!text || text.length > 45 || text.includes('%') || isIP(text) === 0) return null;
  return text;
}

/** Lee la salida del script; lo que no se entiende se descarta. */
export function parseAuthLog(stdout: string, now = new Date()): ParsedAuthLog {
  const events: ParsedAuthEvent[] = [];
  const keys = new Map<string, AuthKeyFingerprint>();
  const lines = stdout.split('\n').map((line) => line.split('\t'));
  const zone = lines.find((f) => f[0] === 'Z' && f.length === 3);
  const offset = parseOffset(zone?.[1]) ?? 0;
  const serverNow = /^\d{9,11}$/.test(zone?.[2] ?? '') ? new Date(Number(zone![2]) * 1000) : null;
  for (const f of lines) {
    if (f[0] === 'E' && f.length === 6) {
      const at = parseAuthTimestamp(f[1]!, now, offset);
      if (!at || !KINDS.has(f[2]!)) continue;
      const value = (v: string | undefined, re: RegExp) => (v && v !== '?' && re.test(v) ? v : null);
      events.push({
        at,
        kind: f[2] as AuthEventKind,
        user: value(f[3], USER),
        sourceIp: sourceIpOf(value(f[4], /^[0-9A-Fa-f:.]+$/)),
        method: value(f[5], METHOD),
      });
    } else if (f[0] === 'K' && f.length === 3 && USER.test(f[1]!) && FINGERPRINT.test(f[2]!)) {
      keys.set(`${f[1]}\0${f[2]}`, { user: f[1]!, fingerprint: f[2]! });
    }
  }
  // El script deja para el final las líneas que espera emparejar: en orden de fecha (estable).
  events.sort((a, b) => a.at.getTime() - b.at.getTime());
  return { events, keys: [...keys.values()], serverNow };
}

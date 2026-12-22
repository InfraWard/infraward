// Sin tipos de Node en la web: lo justo de `fs`, cargado en tiempo de ejecución (Vitest corre en Node).
interface Dirent {
  name: string;
  isDirectory(): boolean;
}
interface NodeFs {
  readdirSync(dir: string, options: { withFileTypes: true }): Dirent[];
  readFileSync(path: string, encoding: 'utf8'): string;
}
const join = (...parts: string[]) => parts.join('/');
const cwd = (
  globalThis as unknown as { process: { cwd(): string } }
).process.cwd();
import en from '../../../../public/i18n/en.json';
import es from '../../../../public/i18n/es.json';
import ru from '../../../../public/i18n/ru.json';

/** Claves hoja (`a.b.c`) de un fichero de textos. */
function keys(node: unknown, prefix = ''): string[] {
  if (typeof node !== 'object' || node === null || Array.isArray(node)) return [prefix];
  return Object.entries(node).flatMap(([k, v]) => keys(v, prefix ? `${prefix}.${k}` : k));
}

function sources(fs: NodeFs, dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return sources(fs, path);
    return /\.(ts|html)$/.test(e.name) && !e.name.endsWith('.spec.ts') ? [path] : [];
  });
}

const params = (text: unknown) =>
  typeof text === 'string' ? [...text.matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]).sort() : [];

// Textos de la web (issue #6): los idiomas tienen las mismas claves y los mismos parámetros,
// con las formas plurales adicionales del ruso. Falla en CI si falta una traducción.
describe('textos de la web (i18n)', () => {
  const enKeys = new Set(keys(en));
  const esKeys = new Set(keys(es));
  const ruKeys = new Set(keys(ru));

  const ruPluralKeys = [...enKeys]
    .filter(
      (key) =>
        !key.startsWith('sharedTypes.') &&
        key.endsWith('.one') &&
        enKeys.has(key.replace(/\.one$/, '.other')),
    )
    .flatMap((key) => [
      key.replace(/\.one$/, '.few'),
      key.replace(/\.one$/, '.many'),
    ]);

  const expectedRuKeys = new Set([...enKeys, ...ruPluralKeys]);

  it('en.json y es.json tienen las mismas claves', () => {
    expect([...esKeys].filter((k) => !enKeys.has(k))).toEqual([]);
    expect([...enKeys].filter((k) => !esKeys.has(k))).toEqual([]);
  });

  it('cada texto tiene los mismos parámetros en los dos idiomas', () => {
    const get = (root: unknown, key: string) =>
      key
        .split('.')
        .reduce<unknown>((n, p) => (n as Record<string, unknown>)?.[p], root);
    const mismatched = [...esKeys].filter(
      (k) =>
        JSON.stringify(params(get(es, k))) !==
        JSON.stringify(params(get(en, k))),
    );
    expect(mismatched).toEqual([]);
  });

  it('ru.json tiene todas las claves y las formas plurales necesarias', () => {
    expect([...expectedRuKeys].filter((key) => !ruKeys.has(key))).toEqual([]);
    expect([...ruKeys].filter((key) => !expectedRuKeys.has(key))).toEqual([]);
  });

  it('los textos en ruso conservan los parámetros de interpolación', () => {
    const get = (root: unknown, key: string) =>
      key
        .split('.')
        .reduce<unknown>((n, p) => (n as Record<string, unknown>)?.[p], root);

    const mismatched = [...expectedRuKeys].filter((key) => {
      const enKey = enKeys.has(key)
        ? key
        : key.replace(/\.(few|many)$/, '.other');

      return (
        JSON.stringify(params(get(ru, key))) !==
        JSON.stringify(params(get(en, enKey)))
      );
    });

    expect(mismatched).toEqual([]);
  });

  it('toda clave que usa el código existe', async () => {
    const module = 'node:fs';
    const fs = (await import(/* @vite-ignore */ module)) as NodeFs;
    const used = new Set<string>();
    for (const file of sources(fs, join(cwd, 'src/app'))) {
      const text = fs.readFileSync(file, 'utf8');
      for (const m of text.matchAll(
        /'([a-zA-Z][\w]*(?:\.[\w]+)+)'\s*\|\s*transloco/g,
      ))
        used.add(m[1]!);
      for (const m of text.matchAll(
        /\btranslate(?:<\w+>)?\('([a-zA-Z][\w]*(?:\.[\w]+)+)'/g,
      ))
        used.add(m[1]!);
    }
    expect(used.size).toBeGreaterThan(1000);
    expect([...used].filter((k) => !esKeys.has(k))).toEqual([]);
  });

  it('las plantillas no tienen texto en español fuera de `| transloco`', async () => {
    const module = 'node:fs';
    const fs = (await import(/* @vite-ignore */ module)) as NodeFs;
    const spanish =
      /[áéíóúñ¿¡]|(?:^|[\s(])(?:de|la|el|los|las|y|con|para|por|sin|del|una|un)(?=[\s.,:)])/i;
    const found: string[] = [];
    for (const file of sources(fs, join(cwd, 'src/app'))) {
      const text = fs.readFileSync(file, 'utf8');
      const templates = file.endsWith('.html')
        ? [text]
        : [...text.matchAll(/template:\s*`([\s\S]*?)`/g)].map((m) => m[1]!);
      for (const t of templates) {
        const bare = t
          .replace(/<!--[\s\S]*?-->/g, '')
          .replace(/<(code|pre|kbd|samp)\b[\s\S]*?<\/\1>/g, '')
          .replace(/\{\{[\s\S]*?\}\}/g, ' ')
          .replace(/<[^>]*>/g, '\n')
          .replace(/@\w+[^{\n]*\{|\}/g, '\n');
        for (const line of bare.split('\n'))
          if (spanish.test(line.trim()))
            found.push(`${file.replace(cwd, '')}: ${line.trim()}`);
      }
    }
    expect(found).toEqual([]);
  });

  // `<p-tag value="Operativo">` no es texto entre etiquetas: lo de arriba no lo ve. Un atributo de
  // texto con un valor fijo legible (espacios, mayúscula inicial o acentos) tiene que ir traducido
  // (`[value]="'clave' | transloco"`); los identificadores (`value="profile"`) y las siglas (`KEV`)
  // valen tal cual.
  it('los atributos de texto de las plantillas no llevan un texto fijo', async () => {
    const module = 'node:fs';
    const fs = (await import(/* @vite-ignore */ module)) as NodeFs;
    const attr =
      /\s(value|label|header|placeholder|title|pTooltip|tooltip|aria-label|ariaLabel|emptyMessage|alt|subheader|confirmLabel|rejectLabel|acceptLabel|selectedItemsLabel|emptyFilterMessage|emptySelectionMessage|filterPlaceholder)="([^"]*)"/g;
    const readable = (v: string) =>
      v !== 'InfraWard' &&
      !v.includes('{{') &&
      /[A-Za-zÀ-ú]{2,}/.test(v) &&
      !/^[A-Z0-9 ._:/+-]+$/.test(v) &&
      (/\s/.test(v) || /^[A-ZÁÉÍÓÚÑ][a-záéíóúñ]/.test(v) || /[áéíóúñ]/.test(v));
    const found: string[] = [];
    for (const file of sources(fs, join(cwd, 'src/app'))) {
      const text = fs.readFileSync(file, 'utf8');
      const templates = file.endsWith('.html')
        ? [text]
        : [...text.matchAll(/template:\s*`([\s\S]*?)`/g)].map((m) => m[1]!);
      for (const t of templates)
        for (const m of t.replace(/<!--[\s\S]*?-->/g, '').matchAll(attr))
          if (readable(m[2]!))
            found.push(`${file.replace(cwd, '')}: ${m[1]}="${m[2]}"`);
    }
    expect(found).toEqual([]);
  });
});

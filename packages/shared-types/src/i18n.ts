import { EN_TEXTS } from './i18n.en.js';

/**
 * Textos de shared-types (issue #6): etiquetas y frases que comparten la web y el backend. Por
 * defecto, en inglés (`EN_TEXTS`, lo que usan la API y el worker); la web registra su traductor
 * (`setUiTextTranslator`) con los mismos textos en cada idioma (`sharedTypes.<clave>`).
 */
export type UiTextParams = Record<string, unknown>;
export type UiTextTranslator = (key: string, params?: UiTextParams) => string;

/** `{{nombre}}` → su valor (como Transloco). */
export function interpolate(template: string, params: UiTextParams = {}): string {
  return template.replace(/\{\{\s*(\w+)\s*\}\}/g, (m, name: string) =>
    name in params ? String(params[name]) : m,
  );
}

const english: UiTextTranslator = (key, params) => interpolate(EN_TEXTS[key] ?? key, params);
let translator: UiTextTranslator = english;
let locale = 'en';

/**
 * La web pone el suyo al arrancar (y los tests, el de español), con el locale de los números.
 * null = volver al inglés.
 */
export function setUiTextTranslator(fn: UiTextTranslator | null, uiLocale = 'en'): void {
  translator = fn ?? english;
  locale = fn ? uiLocale : 'en';
}

/** Locale con el que se formatean los números de los textos (`toLocaleString`). */
export function uiLocale(): string {
  return locale;
}

export function uiText(key: string, params?: UiTextParams): string {
  return translator(key, params);
}

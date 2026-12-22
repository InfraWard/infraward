import { UI_LANGUAGES, type UiLanguage } from '@infraward/shared-types';

/** Donde se guarda el idioma elegido (también sin sesión, en el login). */
export const LANGUAGE_STORAGE_KEY = 'infraward.lang';

/** Idioma por defecto: inglés (issue #6). */
export const DEFAULT_LANGUAGE: UiLanguage = 'en';

/** Locale de Angular (fechas y números) de cada idioma. */
export const LOCALE_OF: Record<UiLanguage, string> = {
  en: 'en',
  es: 'es',
  ru: 'ru',
};

export function isUiLanguage(value: unknown): value is UiLanguage {
  return typeof value === 'string' && (UI_LANGUAGES as readonly string[]).includes(value);
}

/**
 * Idioma con el que arranca la web: el guardado (lo pone el login con la preferencia del usuario
 * o el selector) o, si no hay, el primer idioma compatible del navegador.
 * Si ninguno es compatible, se usa el inglés.
 */
export function initialLanguage(
  stored: string | null = readStored(),
  preferred: readonly string[] = typeof navigator === 'undefined' ? [] : navigator.languages ?? [],
): UiLanguage {
  if (isUiLanguage(stored)) return stored;
  for (const tag of preferred) {
    const base = tag.toLowerCase().split('-')[0];
    if (isUiLanguage(base)) return base;
  }
  return DEFAULT_LANGUAGE;
}

function readStored(): string | null {
  try {
    return localStorage.getItem(LANGUAGE_STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Guarda el idioma para el próximo arranque (sin almacenamiento, no pasa nada). */
export function storeLanguage(lang: UiLanguage): void {
  try {
    localStorage.setItem(LANGUAGE_STORAGE_KEY, lang);
  } catch {
    // Navegación privada sin almacenamiento: dura lo que la pestaña.
  }
}

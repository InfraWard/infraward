import { DOCUMENT } from '@angular/common';
import { inject } from '@angular/core';
import { TranslocoService, translate } from '@jsverse/transloco';
import { setUiTextTranslator, type UiLanguage } from '@infraward/shared-types';
import { Optimus } from '@openng/optimus-ui/config';
import { firstValueFrom } from 'rxjs';
import { initialLanguage, LOCALE_OF, storeLanguage } from './language';

/** Idioma activo: el `LOCALE_ID` (fechas y números) lo lee al crearse la primera pantalla. */
let active: UiLanguage = initialLanguage();

export function activeLanguage(): UiLanguage {
  return active;
}

/** Fija el idioma activo sin cargar nada (los tests, en español). */
export function setActiveLanguage(lang: UiLanguage): void {
  active = lang;
}

/** `LOCALE_ID` del idioma activo (no cambia hasta recargar: Angular lo lee una vez). */
export function activeLocale(): string {
  return LOCALE_OF[active];
}

/**
 * Pone un idioma: carga sus textos, `<html lang>` y los textos propios de OptimusNG (filtros,
 * calendario, contraseñas…). Las fechas y números siguen el del arranque hasta recargar.
 */
export async function applyLanguage(
  lang: UiLanguage,
  transloco: TranslocoService,
  document: Document,
  optimus: Optimus | null,
): Promise<void> {
  active = lang;
  await firstValueFrom(transloco.load(lang));
  transloco.setActiveLang(lang);
  // Etiquetas de shared-types (en el backend, en inglés): las de este idioma.
  setUiTextTranslator((key, params) => translate(`sharedTypes.${key}`, params), LOCALE_OF[lang]);
  document.documentElement.lang = LOCALE_OF[lang];
  optimus?.setTranslation(
    transloco.translateObject('optimus') as Parameters<Optimus['setTranslation']>[0],
  );
}

/**
 * Idioma al arrancar (en el inicializador, tras recuperar la sesión): el del usuario si lo
 * eligió (y se guarda para el login de la próxima vez); si no, el guardado o el del navegador.
 */
export function languageInitializer(): (
  userLocale: UiLanguage | null | undefined,
) => Promise<void> {
  // En el contexto de inyección (antes de cualquier await).
  const transloco = inject(TranslocoService);
  const document = inject(DOCUMENT);
  const optimus = inject(Optimus, { optional: true });
  return async (userLocale) => {
    if (userLocale) storeLanguage(userLocale);
    await applyLanguage(
      userLocale ?? initialLanguage(),
      transloco,
      document,
      optimus,
    );
  };
}

/**
 * Plural según el idioma activo: one/other para inglés y español,
 * y las categorías de Intl.PluralRules para ruso.
 */
export function plural(
  key: string,
  count: number,
  params: Record<string, unknown> = {},
): string {
  const form =
    active === 'ru'
      ? new Intl.PluralRules('ru').select(count)
      : count === 1
        ? 'one'
        : 'other';

  return translate(`${key}.${form}`, { count, ...params });
}

import { uiText } from './i18n.js';

/**
 * Texto que se guarda para escribirlo después en el idioma de quien lo lee (issue #6): una clave
 * de shared-types y sus parámetros. Un parámetro puede ser otro `UiMessage` o una lista de ellos
 * (se unen con `sep`, «; » por defecto); los textos libres (nombres, IPs, errores) van tal cual.
 */
export interface UiMessage {
  key: string;
  params?: Record<string, UiMessageParam>;
  /** Separador de las listas de `params`. */
  sep?: string;
}
export type UiMessageParam = string | number | null | UiMessage | UiMessageParam[];

export function uiMessage(key: string, params?: Record<string, UiMessageParam>, sep?: string): UiMessage {
  return { key, ...(params ? { params } : {}), ...(sep ? { sep } : {}) };
}

/** `{{count}}` → la variante `.one` o `.other` de la clave. */
export function pluralMessage(
  key: string,
  count: number,
  params: Record<string, UiMessageParam> = {},
): UiMessage {
  return uiMessage(`${key}.${count === 1 ? 'one' : 'other'}`, { count, ...params });
}

/** « y 3 más» (o nada) detrás de una lista recortada a `shown`. */
export function andMore(total: number, shown: number): UiMessage | '' {
  return total > shown ? uiMessage('messages.and_more', { count: total - shown }) : '';
}

function isMessage(value: unknown): value is UiMessage {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && 'key' in value;
}

/** El texto en el idioma activo (en el backend, inglés). */
export function renderUiMessage(message: UiMessage): string {
  const render = (value: UiMessageParam, sep: string): string =>
    value === null
      ? ''
      : Array.isArray(value)
        ? value.map((v) => render(v, sep)).join(sep)
        : isMessage(value)
          ? renderUiMessage(value)
          : String(value);
  const params = Object.fromEntries(
    Object.entries(message.params ?? {}).map(([k, v]) => [k, render(v, message.sep ?? '; ')]),
  );
  return uiText(message.key, params);
}

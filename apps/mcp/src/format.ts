import type { Page } from '@infraward/shared-types';

/** Página con lo necesario para pedir la siguiente. */
export interface PageResult<T> {
  total: number;
  offset: number;
  returned: number;
  /** Offset de la página siguiente, o null si no hay más. */
  nextOffset: number | null;
  items: T[];
}

export function pageResult<T, R = T>(
  page: Page<T>,
  offset: number,
  map: (item: T) => R = (item) => item as unknown as R,
): PageResult<R> {
  const returned = page.items.length;
  const next = offset + returned;
  return {
    total: page.total,
    offset,
    returned,
    nextOffset: returned > 0 && next < page.total ? next : null,
    items: page.items.map(map),
  };
}

/** JSON compacto, recortado a `max` caracteres con un aviso de cómo pedir menos. */
export function toText(data: unknown, max: number): string {
  const text = JSON.stringify(data) ?? 'null';
  if (text.length <= max) return text;
  return (
    `${text.slice(0, max)}\n\n[Output truncated: ${text.length} characters, showing the first ` +
    `${max}. Narrow the filters or lower "limit" to see the rest.]`
  );
}

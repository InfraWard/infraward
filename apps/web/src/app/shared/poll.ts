import {
  defer,
  EMPTY,
  expand,
  filter,
  fromEvent,
  map,
  type Observable,
  of,
  switchMap,
  take,
  timer,
} from 'rxjs';

/**
 * Emite enseguida si la pestaña está a la vista y, si está oculta, cuando vuelva a estarlo. Para
 * que los sondeos no sigan pidiendo datos (y cargando la API) en pestañas que nadie mira.
 */
export function whenVisible(doc: Document = document): Observable<void> {
  return defer(() =>
    doc.visibilityState === 'hidden'
      ? fromEvent(doc, 'visibilitychange').pipe(
          filter(() => doc.visibilityState !== 'hidden'),
          take(1),
          map(() => undefined),
        )
      : of(undefined),
  );
}

/**
 * Pide `load` y, mientras `busy` diga que hay trabajo pendiente, lo vuelve a pedir cada
 * `intervalMs`. Sin trabajo pendiente, termina (no hay sondeo en reposo). Con la pestaña oculta
 * espera a que vuelva a estar a la vista antes de la siguiente petición.
 */
export function pollWhile<T>(
  load: () => Observable<T>,
  busy: (value: T) => boolean,
  intervalMs: number,
  doc: Document = document,
): Observable<T> {
  return load().pipe(
    expand((value) =>
      busy(value)
        ? timer(intervalMs).pipe(
            switchMap(() => whenVisible(doc)),
            switchMap(load),
          )
        : EMPTY,
    ),
  );
}

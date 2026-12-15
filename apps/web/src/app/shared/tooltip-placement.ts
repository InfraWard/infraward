import { Tooltip } from '@openng/optimus-ui/tooltip';

/** Distancia mínima entre un tooltip y el borde de la ventana. */
export const TOOLTIP_MARGIN = 8;

type Side = 'top' | 'bottom' | 'left' | 'right';

/** Orden en el que se prueban los lados: el pedido primero (el de OptimusNG, sin cambios). */
const SIDES: Readonly<Record<Side, readonly Side[]>> = {
  right: ['right', 'left', 'top', 'bottom'],
  left: ['left', 'right', 'top', 'bottom'],
  top: ['top', 'bottom', 'right', 'left'],
  bottom: ['bottom', 'top', 'right', 'left'],
};

export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface Viewport {
  width: number;
  height: number;
}

/**
 * Área visible de verdad: sin la barra de scroll. OptimusNG usa `window.innerWidth`, que la incluye,
 * y daba por buenos tooltips que acababan debajo de ella (o que alargaban la página en horizontal).
 */
export function visibleViewport(doc: Document = document): Viewport {
  const root = doc.documentElement;
  const win = doc.defaultView;
  return {
    width: root.clientWidth || win?.innerWidth || 0,
    height: root.clientHeight || win?.innerHeight || 0,
  };
}

/** ¿Cabe la caja entera en la ventana, con el margen? */
export function fitsIn(box: Box, viewport: Viewport, margin = TOOLTIP_MARGIN): boolean {
  return (
    box.left >= margin &&
    box.top >= margin &&
    box.right <= viewport.width - margin &&
    box.bottom <= viewport.height - margin
  );
}

/**
 * Desplazamiento horizontal que mete la caja en la ventana (0 si ya cabe). Si es más ancha que la
 * ventana, queda pegada al margen izquierdo (el texto se lee desde el principio).
 */
export function horizontalShift(box: Box, viewport: Viewport, margin = TOOLTIP_MARGIN): number {
  let shift = 0;
  if (box.right > viewport.width - margin) shift = viewport.width - margin - box.right;
  if (box.left + shift < margin) shift = margin - box.left;
  return shift;
}

type TooltipInternals = Tooltip & {
  container: HTMLElement | null;
  el: { nativeElement: HTMLElement };
};

const ALIGN: Readonly<Record<Side, (t: Tooltip) => void>> = {
  top: (t) => t.alignTop(),
  bottom: (t) => t.alignBottom(),
  left: (t) => t.alignLeft(),
  right: (t) => t.alignRight(),
};

/**
 * Coloca el tooltip en el primer lado (del orden de `SIDES`) donde cabe entero en el área visible.
 * Si no cabe en ninguno, arriba (o abajo, si no hay sitio encima) y desplazado en horizontal para
 * no salirse de la ventana, con la flecha apuntando aún al elemento.
 */
export function placeTooltip(tooltip: Tooltip, viewport: Viewport = visibleViewport()): Side | null {
  const t = tooltip as TooltipInternals;
  const container = t.container;
  if (!container) return null;
  const wanted = (t.getOption('tooltipPosition') as Side | undefined) ?? 'right';
  for (const side of SIDES[wanted] ?? SIDES.right) {
    ALIGN[side](t);
    if (fitsIn(container.getBoundingClientRect(), viewport)) return side;
  }
  const host = t.el.nativeElement.getBoundingClientRect();
  const side: Side = host.top - container.offsetHeight >= TOOLTIP_MARGIN ? 'top' : 'bottom';
  ALIGN[side](t);
  const box = container.getBoundingClientRect();
  const shift = horizontalShift(box, viewport);
  if (shift) {
    container.style.left = `${parseFloat(container.style.left || '0') + shift}px`;
    const arrow = t.getArrowElement() as HTMLElement | null;
    if (arrow) {
      // Que siga apuntando al centro del elemento, sin salirse de las esquinas redondeadas.
      const center = host.left + host.width / 2 - (box.left + shift);
      arrow.style.left = `${Math.min(Math.max(center, 12), box.width - 12)}px`;
    }
  }
  return side;
}

let installed = false;

/**
 * Sustituye la colocación de los tooltips de OptimusNG (`pTooltip`) en toda la app. Se instala una
 * vez, al cargar el shell (layout/shell.ts). Junto con el ancho natural de `.p-tooltip` (styles.scss): sin él,
 * OptimusNG medía el tooltip ya pegado al borde, estrechado por el poco sitio que quedaba, y lo
 * dejaba ahí con una palabra por línea.
 */
export function installTooltipPlacement(): void {
  if (installed) return;
  installed = true;
  Tooltip.prototype.align = function (this: Tooltip) {
    placeTooltip(this);
  };
}

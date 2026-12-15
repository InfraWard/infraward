import { Tooltip } from '@openng/optimus-ui/tooltip';
import {
  fitsIn,
  horizontalShift,
  installTooltipPlacement,
  placeTooltip,
  TOOLTIP_MARGIN,
  type Box,
} from './tooltip-placement';

const viewport = { width: 1000, height: 700 };
const box = (left: number, top: number, width: number, height: number): Box => ({
  left,
  top,
  right: left + width,
  bottom: top + height,
});

describe('tooltip-placement', () => {
  describe('fitsIn', () => {
    it('exige el margen con los cuatro bordes', () => {
      expect(fitsIn(box(100, 100, 200, 40), viewport)).toBe(true);
      expect(fitsIn(box(1000 - TOOLTIP_MARGIN - 200, 100, 200, 40), viewport)).toBe(true);
      expect(fitsIn(box(1000 - TOOLTIP_MARGIN - 199, 100, 200, 40), viewport)).toBe(false);
      expect(fitsIn(box(TOOLTIP_MARGIN - 1, 100, 200, 40), viewport)).toBe(false);
      expect(fitsIn(box(100, 700 - 30, 200, 40), viewport)).toBe(false);
    });
  });

  describe('horizontalShift', () => {
    it('no mueve lo que ya cabe', () => {
      expect(horizontalShift(box(100, 0, 200, 40), viewport)).toBe(0);
    });
    it('mete en la ventana lo que se sale por la derecha o la izquierda', () => {
      expect(horizontalShift(box(900, 0, 200, 40), viewport)).toBe(1000 - TOOLTIP_MARGIN - 1100);
      expect(horizontalShift(box(-50, 0, 200, 40), viewport)).toBe(TOOLTIP_MARGIN + 50);
    });
    it('lo más ancho que la ventana queda pegado al margen izquierdo', () => {
      expect(horizontalShift(box(300, 0, 1200, 40), viewport)).toBe(TOOLTIP_MARGIN - 300);
    });
  });

  describe('placeTooltip', () => {
    /** Tooltip falso: cada lado deja el contenedor en la caja que se le diga. */
    function fakeTooltip(position: string, boxes: Record<string, Box>, host: Box) {
      const container = document.createElement('div');
      const arrow = document.createElement('div');
      let current: Box = box(-999, -999, 0, 0);
      container.getBoundingClientRect = () =>
        ({ ...current, width: current.right - current.left, height: current.bottom - current.top }) as DOMRect;
      Object.defineProperty(container, 'offsetHeight', { get: () => current.bottom - current.top });
      const el = document.createElement('span');
      el.getBoundingClientRect = () =>
        ({ ...host, width: host.right - host.left, height: host.bottom - host.top }) as DOMRect;
      const tried: string[] = [];
      const side = (name: string) => () => {
        tried.push(name);
        current = boxes[name]!;
        container.style.left = `${current.left}px`;
      };
      const tooltip = {
        container,
        el: { nativeElement: el },
        getOption: (o: string) => (o === 'tooltipPosition' ? position : undefined),
        getArrowElement: () => arrow,
        alignTop: side('top'),
        alignBottom: side('bottom'),
        alignLeft: side('left'),
        alignRight: side('right'),
      } as unknown as Tooltip;
      return { tooltip, tried, container, arrow };
    }

    it('a la derecha si cabe', () => {
      const t = fakeTooltip('right', { right: box(500, 100, 100, 30) }, box(400, 100, 90, 30));
      expect(placeTooltip(t.tooltip, viewport)).toBe('right');
      expect(t.tried).toEqual(['right']);
    });

    it('junto al borde derecho, a la izquierda (sin estrecharlo)', () => {
      const t = fakeTooltip(
        'right',
        { right: box(960, 100, 90, 30), left: box(850, 100, 90, 30) },
        box(940, 100, 16, 16),
      );
      expect(placeTooltip(t.tooltip, viewport)).toBe('left');
      expect(t.tried).toEqual(['right', 'left']);
    });

    it('si no cabe en ningún lado, arriba y desplazado dentro de la ventana, con la flecha al elemento', () => {
      const wide = 352;
      const t = fakeTooltip(
        'right',
        {
          right: box(990, 300, wide, 80),
          left: box(-340, 300, wide, 80),
          top: box(820, 210, wide, 80),
          bottom: box(820, 330, wide, 80),
        },
        box(950, 300, 40, 20),
      );
      expect(placeTooltip(t.tooltip, viewport)).toBe('top');
      expect(t.tried).toEqual(['right', 'left', 'top', 'bottom', 'top']);
      const left = 1000 - TOOLTIP_MARGIN - wide;
      expect(t.container.style.left).toBe(`${left}px`);
      // Centro del elemento (970) respecto al tooltip ya desplazado.
      expect(t.arrow.style.left).toBe(`${970 - left}px`);
    });

    it('abajo si no hay sitio encima', () => {
      const t = fakeTooltip(
        'top',
        {
          top: box(-10, -60, 400, 80),
          bottom: box(-10, 40, 400, 80),
          right: box(60, 10, 400, 80),
          left: box(-450, 10, 400, 80),
        },
        box(10, 10, 40, 20),
      );
      expect(placeTooltip(t.tooltip, { width: 420, height: 700 })).toBe('bottom');
      expect(t.container.style.left).toBe(`${TOOLTIP_MARGIN}px`);
    });
  });

  it('installTooltipPlacement sustituye la colocación de pTooltip una sola vez', () => {
    const original = Tooltip.prototype.align;
    installTooltipPlacement();
    const patched = Tooltip.prototype.align;
    expect(patched).not.toBe(original);
    installTooltipPlacement();
    expect(Tooltip.prototype.align).toBe(patched);
  });
});

import { TestBed } from '@angular/core/testing';
import type { UiLanguage } from '@infraward/shared-types';
import { TranslocoService } from '@jsverse/transloco';
import { firstValueFrom } from 'rxjs';
import {
  activeLanguage,
  activeLocale,
  plural,
  setActiveLanguage,
} from './i18n';

describe('i18n', () => {
  const key = 'shared.graphModel.types.container';

  async function withLanguage(
    lang: UiLanguage,
    check: () => void,
  ): Promise<void> {
    const transloco = TestBed.inject(TranslocoService);
    const previousLanguage = activeLanguage();
    const previousTranslocoLanguage = transloco.getActiveLang();

    try {
      await firstValueFrom(transloco.load(lang));
      transloco.setActiveLang(lang);
      setActiveLanguage(lang);
      check();
    } finally {
      transloco.setActiveLang(previousTranslocoLanguage);
      setActiveLanguage(previousLanguage);
    }
  }

  it('usa las formas plurales del ruso', async () => {
    await withLanguage('ru', () => {
      expect(plural(key, 0)).toBe('0 контейнеров');
      expect(plural(key, 1)).toBe('1 контейнер');
      expect(plural(key, 2)).toBe('2 контейнера');
      expect(plural(key, 4)).toBe('4 контейнера');
      expect(plural(key, 5)).toBe('5 контейнеров');
      expect(plural(key, 11)).toBe('11 контейнеров');
      expect(plural(key, 12)).toBe('12 контейнеров');
      expect(plural(key, 14)).toBe('14 контейнеров');
      expect(plural(key, 21)).toBe('21 контейнер');
      expect(plural(key, 22)).toBe('22 контейнера');
      expect(plural(key, 25)).toBe('25 контейнеров');
      expect(plural(key, 111)).toBe('111 контейнеров');
      expect(plural(key, 1.5)).toBe('1.5 контейнера');
    });
  });

  it('mantiene las formas plurales del inglés', async () => {
    await withLanguage('en', () => {
      expect(plural(key, 0)).toBe('0 containers');
      expect(plural(key, 1)).toBe('1 container');
      expect(plural(key, 2)).toBe('2 containers');
      expect(plural(key, 21)).toBe('21 containers');
    });
  });

  it('mantiene las formas plurales del español', async () => {
    await withLanguage('es', () => {
      expect(plural(key, 0)).toBe('0 contenedores');
      expect(plural(key, 1)).toBe('1 contenedor');
      expect(plural(key, 2)).toBe('2 contenedores');
      expect(plural(key, 21)).toBe('21 contenedores');
    });
  });

  it('usa el locale ruso cuando el idioma activo es ruso', async () => {
    await withLanguage('ru', () => {
      expect(activeLanguage()).toBe('ru');
      expect(activeLocale()).toBe('ru');
    });
  });
});

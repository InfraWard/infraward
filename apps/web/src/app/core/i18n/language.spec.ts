import { initialLanguage, isUiLanguage, LOCALE_OF } from './language';

describe('language', () => {
  it('reconoce el ruso como idioma compatible', () => {
    expect(isUiLanguage('ru')).toBe(true);
    expect(LOCALE_OF.ru).toBe('ru');
  });

  it('detecta el ruso entre los idiomas del navegador', () => {
    expect(initialLanguage(null, ['ru-RU'])).toBe('ru');
    expect(initialLanguage(null, ['RU-ru'])).toBe('ru');
    expect(initialLanguage(null, ['de-DE', 'ru-RU'])).toBe('ru');
  });

  it('da prioridad al idioma guardado', () => {
    expect(initialLanguage('ru', ['en-US'])).toBe('ru');
    expect(initialLanguage('en', ['ru-RU'])).toBe('en');
    expect(initialLanguage('es', ['ru-RU'])).toBe('es');
  });

  it('respeta el orden de los idiomas del navegador', () => {
    expect(initialLanguage(null, ['en-US', 'ru-RU'])).toBe('en');
    expect(initialLanguage(null, ['es-ES', 'ru-RU'])).toBe('es');
  });

  it('usa el inglés si no hay ningún idioma compatible', () => {
    expect(initialLanguage(null, ['de-DE'])).toBe('en');
    expect(initialLanguage('invalid', [])).toBe('en');
    expect(initialLanguage(null, [])).toBe('en');
  });
});

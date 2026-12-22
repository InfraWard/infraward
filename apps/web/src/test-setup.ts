// Preparación común de los tests de la web (setupFiles de `ng test`).
//
// El builder de Angular ejecuta Vitest con `isolate: false`: los ficheros de spec que caen en el
// mismo worker comparten módulos y globales. Lo que un spec deja puesto lo hereda el siguiente,
// y como el reparto de ficheros entre workers cambia de una ejecución a otra, los fallos salen
// solo a veces. Aquí se deja limpio lo que es global.
import { registerLocaleData } from '@angular/common';
import localeEs from '@angular/common/locales/es';
import localeRu from '@angular/common/locales/ru';
import {
  LOCALE_ID,
  createEnvironmentInjector,
  Injector,
  ɵINJECTOR_SCOPE as INJECTOR_SCOPE,
  type EnvironmentInjector,
} from '@angular/core';
import { TestBed } from '@angular/core/testing';
import {
  provideTransloco,
  TranslocoService,
  TranslocoTestingModule,
  type TranslocoTestingOptions,
} from '@jsverse/transloco';
import en from '../public/i18n/en.json';
import es from '../public/i18n/es.json';
import ru from '../public/i18n/ru.json';
import { primeSessionForTests } from './app/core/auth/auth.service';
import { setUiTextTranslator } from '@infraward/shared-types';
import { setActiveLanguage } from './app/core/i18n/i18n';

// Textos (issue #6): los specs comprueban los de verdad en español, con los JSON de public/i18n.
const TRANSLOCO: TranslocoTestingOptions = {
  langs: { es, en, ru },
  translocoConfig: {
    availableLangs: ['en', 'es', 'ru'],
    defaultLang: 'es',
    fallbackLang: 'en',
    missingHandler: { useFallbackTranslation: true, logMissingKey: false },
  },
  preloadLangs: true,
};
// `translate()` fuera de las plantillas usa la instancia global de Transloco: una desde el
// principio (cada TestBed crea después la suya, con los mismos textos).
const injector = createEnvironmentInjector(
  // Ámbito `root`: TranslocoService es `providedIn: 'root'`.
  [
    { provide: INJECTOR_SCOPE, useValue: 'root' },
    provideTransloco({ config: TRANSLOCO.translocoConfig! }),
  ],
  Injector.NULL as unknown as EnvironmentInjector,
);
const global = injector.get(TranslocoService);
global.setTranslation(es, 'es');
global.setTranslation(en, 'en');
global.setTranslation(ru, 'ru');
global.setActiveLang('es');
setActiveLanguage('es');
setUiTextTranslator(
  (key, params) => global.translate(`sharedTypes.${key}`, params),
  'es',
);
registerLocaleData(localeEs);
registerLocaleData(localeRu);
const withTransloco = () =>
  TestBed.configureTestingModule({
    imports: [TranslocoTestingModule.forRoot(TRANSLOCO)],
    providers: [{ provide: LOCALE_ID, useValue: 'es' }],
  });
// También tras un `TestBed.resetTestingModule()` a mitad de un test (algunos specs lo hacen).
const reset = TestBed.resetTestingModule.bind(TestBed);
TestBed.resetTestingModule = () => {
  const result = reset();
  withTransloco();
  return result;
};
beforeEach(withTransloco);

// Sin sesión salvo que el test la ponga con storeSession(). Si no, un AuthService nuevo arranca
// con la del último spec que la usó (p. ej. un admin, que ve la columna de selección múltiple).
beforeEach(() => primeSessionForTests(null));

// jsdom no tiene ResizeObserver (lo usan las pestañas desplazables, gráficos y la terminal).
// Uno completo y único: si cada spec pone el suyo con `??=`, gana el primero que se carga, y
// alguno no tenía unobserve, que las pestañas llaman al destruirse.
const noop = (): void => undefined;
globalThis.ResizeObserver ??= class {
  observe = noop;
  unobserve = noop;
  disconnect = noop;
};

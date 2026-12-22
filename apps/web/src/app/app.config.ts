import { registerLocaleData } from '@angular/common';
import {
  provideHttpClient,
  withFetch,
  withInterceptors,
} from '@angular/common/http';
import localeEs from '@angular/common/locales/es';
import localeRu from '@angular/common/locales/ru';
import { provideTransloco } from '@jsverse/transloco';
import { UI_LANGUAGES } from '@infraward/shared-types';
import {
  ApplicationConfig,
  inject,
  isDevMode,
  LOCALE_ID,
  provideAppInitializer,
  provideBrowserGlobalErrorListeners,
} from '@angular/core';
import { provideRouter, withComponentInputBinding } from '@angular/router';
import { provideOptimus } from '@openng/optimus-ui/config';
import { routes } from './app.routes';
import { authInterceptor } from './core/auth/auth.interceptor';
import { AuthService } from './core/auth/auth.service';
import { InfraWardPreset } from './theme';
import { activeLanguage, activeLocale, languageInitializer } from './core/i18n/i18n';
import { DEFAULT_LANGUAGE } from './core/i18n/language';
import { HttpTranslocoLoader } from './core/i18n/transloco-loader';

// El inglés va incluido en Angular; el español y el ruso se registran.
registerLocaleData(localeEs);
registerLocaleData(localeRu);

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideRouter(routes, withComponentInputBinding()),
    provideHttpClient(withFetch(), withInterceptors([authInterceptor])),
    provideTransloco({
      config: {
        availableLangs: [...UI_LANGUAGES],
        defaultLang: activeLanguage(),
        fallbackLang: DEFAULT_LANGUAGE,
        missingHandler: { useFallbackTranslation: true },
        reRenderOnLangChange: true,
        prodMode: !isDevMode(),
      },
      loader: HttpTranslocoLoader,
    }),
    // La sesión vive en una cookie httpOnly: antes de la primera navegación se pregunta a la API.
    // Después, el idioma (el del usuario si lo eligió) con sus textos ya cargados.
    provideAppInitializer(async () => {
      const auth = inject(AuthService);
      const initLanguage = languageInitializer();
      await auth.restore();
      await initLanguage(auth.user()?.locale);
    }),
    provideOptimus({
      theme: {
        preset: InfraWardPreset,
        options: {
          // Igual que la variante `dark:` de Tailwind: sigue al sistema.
          darkModeSelector: 'system',
          cssLayer: { name: 'optimus', order: 'theme, base, optimus' },
        },
      },
    }),
    { provide: LOCALE_ID, useFactory: activeLocale },
  ],
};

import { DOCUMENT } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { TranslocoService } from '@jsverse/transloco';
import type { UiLanguage, UserProfile } from '@infraward/shared-types';
import { Optimus } from '@openng/optimus-ui/config';
import { firstValueFrom } from 'rxjs';
import { API_BASE_URL } from '../api/api-base-url';
import { activeLanguage, applyLanguage } from './i18n';
import { storeLanguage } from './language';

/** Cambiar de idioma (selector de Ajustes y del login) y seguir el del usuario al entrar. */
@Injectable({ providedIn: 'root' })
export class LanguageService {
  private readonly transloco = inject(TranslocoService);
  private readonly document = inject(DOCUMENT);
  private readonly optimus = inject(Optimus, { optional: true });
  private readonly http = inject(HttpClient);
  private readonly api = inject(API_BASE_URL);

  get current(): UiLanguage {
    return activeLanguage();
  }

  /** Sin sesión (login): solo en este navegador. */
  async useLocally(lang: UiLanguage): Promise<void> {
    storeLanguage(lang);
    await applyLanguage(lang, this.transloco, this.document, this.optimus);
  }

  /**
   * Con sesión: se guarda en el usuario y se recarga, para que fechas y números (el `LOCALE_ID`
   * de Angular, que se lee una vez) también cambien.
   */
  async save(lang: UiLanguage): Promise<void> {
    await firstValueFrom(this.http.patch<UserProfile>(`${this.api}/auth/me`, { locale: lang }));
    storeLanguage(lang);
    this.document.defaultView?.location.reload();
  }

  /** Tras el login: si el usuario eligió otro idioma, se pone (textos al momento). */
  async follow(user: UserProfile): Promise<void> {
    if (!user.locale || user.locale === activeLanguage()) return;
    await this.useLocally(user.locale);
  }
}

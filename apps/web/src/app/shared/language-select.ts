import { Component, computed, inject, input } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { TranslocoPipe, translate } from '@jsverse/transloco';
import { UI_LANGUAGES, type UiLanguage } from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { SelectModule } from '@openng/optimus-ui/select';
import { LanguageService } from '../core/i18n/language.service';
import { apiErrorMessage } from './api-errors';

const LANGUAGE_LABELS: Record<UiLanguage, string> = {
  en: 'English',
  es: 'Español',
  ru: 'Русский',
};

/**
 * Selector de idioma (issue #6). Con sesión se guarda en el usuario y la página se recarga (para
 * que fechas y números también cambien); sin sesión (login), solo en este navegador.
 */
@Component({
  selector: 'app-language-select',
  imports: [FormsModule, SelectModule, TranslocoPipe],
  template: `
    <p-select
      [inputId]="inputId()"
      [options]="options()"
      optionLabel="label"
      optionValue="value"
      [ngModel]="language.current"
      (ngModelChange)="change($event)"
      [ariaLabel]="'language.label' | transloco"
      size="small"
      data-language-select
    />
  `,
})
export class LanguageSelect {
  protected readonly language = inject(LanguageService);
  private readonly messages = inject(MessageService, { optional: true });

  /** true: se guarda en el usuario (Ajustes); false: solo en el navegador (login). */
  readonly persist = input(false);
  readonly inputId = input('language');

  /** Cada idioma en su propio idioma (no se traduce). */
  protected readonly options = computed(() =>
    UI_LANGUAGES.map((value) => ({ value, label: LANGUAGE_LABELS[value] })),
  );

  protected async change(lang: UiLanguage): Promise<void> {
    if (lang === this.language.current) return;
    try {
      if (this.persist()) await this.language.save(lang);
      else await this.language.useLocally(lang);
    } catch (err) {
      this.messages?.add({
        severity: 'error',
        summary: apiErrorMessage(err, translate('language.saveFailed')),
      });
    }
  }
}

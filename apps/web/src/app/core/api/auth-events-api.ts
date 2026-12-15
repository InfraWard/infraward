import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import type {
  AuthAlertSettings,
  AuthEventPage,
  AuthEventQuery,
  AuthOverview,
} from '@infraward/shared-types';
import type { Observable } from 'rxjs';
import { API_BASE_URL } from './api-base-url';
import { toParams } from './query-params';

/** Accesos a los servidores y reglas de aviso (issue #11, DESIGN §19). */
@Injectable({ providedIn: 'root' })
export class AuthEventsApi {
  private readonly http = inject(HttpClient);
  private readonly api = inject(API_BASE_URL);

  events(assetId: string, query: AuthEventQuery = {}): Observable<AuthEventPage> {
    return this.http.get<AuthEventPage>(
      `${this.api}/assets/${encodeURIComponent(assetId)}/auth-events`,
      { params: toParams({ ...query }) },
    );
  }

  overview(assetId: string): Observable<AuthOverview> {
    return this.http.get<AuthOverview>(
      `${this.api}/assets/${encodeURIComponent(assetId)}/auth-overview`,
    );
  }

  settings(): Observable<AuthAlertSettings> {
    return this.http.get<AuthAlertSettings>(`${this.api}/settings/auth-alerts`);
  }

  saveSettings(body: AuthAlertSettings): Observable<AuthAlertSettings> {
    return this.http.put<AuthAlertSettings>(`${this.api}/settings/auth-alerts`, body);
  }
}

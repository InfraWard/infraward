import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import type {
  AffectedSearchQuery,
  AffectedSearchResult,
  CveWatchFeedStatus,
  CveWatchSettings,
  EarlyWarning,
  EarlyWarningPage,
  EarlyWarningQuery,
  EnqueueJobResponse,
  RescanAffectedResponse,
} from '@infraward/shared-types';
import type { Observable } from 'rxjs';
import { API_BASE_URL } from './api-base-url';
import { toParams } from './query-params';

/** «¿Estoy afectado?» y avisos tempranos de CVEs nuevos (issue #5, DESIGN §9). */
@Injectable({ providedIn: 'root' })
export class AffectedApi {
  private readonly http = inject(HttpClient);
  private readonly api = inject(API_BASE_URL);

  search(query: AffectedSearchQuery): Observable<AffectedSearchResult> {
    return this.http.get<AffectedSearchResult>(`${this.api}/vulnerabilities/affected`, {
      params: toParams({ ...query }),
    });
  }

  rescan(assetIds: string[]): Observable<RescanAffectedResponse> {
    return this.http.post<RescanAffectedResponse>(`${this.api}/vulnerabilities/affected/rescan`, {
      assetIds,
    });
  }

  earlyWarnings(query: EarlyWarningQuery = {}): Observable<EarlyWarningPage> {
    return this.http.get<EarlyWarningPage>(`${this.api}/vulnerabilities/early-warnings`, {
      params: toParams({ ...query }),
    });
  }

  dismiss(id: string): Observable<EarlyWarning> {
    return this.http.post<EarlyWarning>(
      `${this.api}/vulnerabilities/early-warnings/${encodeURIComponent(id)}/dismiss`,
      {},
    );
  }

  check(): Observable<EnqueueJobResponse> {
    return this.http.post<EnqueueJobResponse>(`${this.api}/vulnerabilities/early-warnings/check`, {});
  }

  feeds(): Observable<CveWatchFeedStatus[]> {
    return this.http.get<CveWatchFeedStatus[]>(`${this.api}/vulnerabilities/early-warnings/feeds`);
  }

  settings(): Observable<CveWatchSettings> {
    return this.http.get<CveWatchSettings>(`${this.api}/settings/cve-watch`);
  }

  saveSettings(body: CveWatchSettings): Observable<CveWatchSettings> {
    return this.http.put<CveWatchSettings>(`${this.api}/settings/cve-watch`, body);
  }
}

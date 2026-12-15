import { HttpClient } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import type {
  ConnectionChangeResponse,
  MergeDuplicateRequest,
  MergeDuplicateResponse,
  UpdateConnectionRequest,
} from '@infraward/shared-types';
import type { Observable } from 'rxjs';
import { API_BASE_URL } from './api-base-url';

/**
 * Dirección de un servidor y unión de duplicados (issue #9, DESIGN §8). Cambiar la dirección y
 * unir piden reautenticación reciente (el interceptor la resuelve).
 */
@Injectable({ providedIn: 'root' })
export class ConnectionApi {
  private readonly http = inject(HttpClient);
  private readonly api = inject(API_BASE_URL);

  change(id: string, body: UpdateConnectionRequest): Observable<ConnectionChangeResponse> {
    return this.http.patch<ConnectionChangeResponse>(
      `${this.api}/assets/${encodeURIComponent(id)}/connection`,
      body,
    );
  }

  mergeIntoOriginal(id: string, body: MergeDuplicateRequest): Observable<MergeDuplicateResponse> {
    return this.http.post<MergeDuplicateResponse>(
      `${this.api}/assets/${encodeURIComponent(id)}/merge-into-original`,
      body,
    );
  }
}

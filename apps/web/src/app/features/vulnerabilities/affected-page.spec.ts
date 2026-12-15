import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { AffectedSearchResult, EarlyWarningPage } from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { storeSession } from '../../testing/session';
import { AffectedPage } from './affected-page';

const WARNINGS: EarlyWarningPage = {
  total: 1,
  items: [
    {
      id: 'w1',
      assetId: 'a1',
      assetName: 'ubuntu-1',
      assetType: 'server',
      vulnerabilityId: 'CVE-2026-98432',
      advisoryId: 'UBUNTU-CVE-2026-98432',
      osvEcosystem: 'Ubuntu:24.04:LTS',
      packageName: 'linux-image-6.8.0-45-generic',
      installedVersion: '6.8.0-45.45',
      fixedVersion: '6.8.0-50.50',
      severity: 'HIGH',
      summary: null,
      state: 'open',
      resolution: null,
      detectedAt: '2026-11-03T10:00:00.000Z',
      resolvedAt: null,
    },
  ],
};

const RESULT: AffectedSearchResult = {
  assets: 1,
  affectedAssets: 1,
  truncated: false,
  items: [
    {
      assetId: 'a1',
      assetName: 'ubuntu-1',
      assetType: 'server',
      packageName: 'linux-image-6.8.0-45-generic',
      srcName: 'linux-signed',
      version: '6.8.0-45.45',
      ecosystem: 'deb',
      osFamily: 'ubuntu',
      osName: '24.04',
      state: 'affected',
      kernel: 'running',
      runningKernel: null,
    },
  ],
};

describe('AffectedPage', () => {
  it('avisos tempranos, búsqueda con rango y re-escaneo de los seleccionados', async () => {
    storeSession('operator');
    TestBed.configureTestingModule({
      imports: [AffectedPage],
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting(), MessageService],
    });
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(AffectedPage);
    fixture.detectChanges();
    http.expectOne((r) => r.url === '/api/vulnerabilities/early-warnings').flush(WARNINGS);
    http.expectOne('/api/vulnerabilities/early-warnings/feeds').flush([]);
    http
      .expectOne('/api/settings/cve-watch')
      .flush({ enabled: true, minSeverity: 'HIGH', includeUnrated: false, kevOnly: false });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-early-warnings]')?.textContent).toContain('CVE-2026-98432');
    // Un operador no descarta (es findings.accept).
    expect(el.querySelector('[data-action="dismiss-warning"]')).toBeNull();

    const page = fixture.componentInstance as unknown as { pkg: string; fixed: string; search(): Promise<void> };
    page.pkg = 'linux';
    page.fixed = '6.8.0-50.50';
    const searched = page.search();
    const req = http.expectOne((r) => r.url === '/api/vulnerabilities/affected');
    expect(req.request.params.get('package')).toBe('linux');
    expect(req.request.params.get('fixed')).toBe('6.8.0-50.50');
    expect(req.request.params.has('osFamily')).toBe(false);
    req.flush(RESULT);
    await searched;
    fixture.detectChanges();
    expect(el.querySelector('[data-affected-summary]')?.textContent).toContain('1 posiblemente afectado');
    expect(el.querySelector('[data-affected-results]')?.textContent).toContain('kernel en uso');

    (fixture.componentInstance as unknown as { selectAffected(): void }).selectAffected();
    fixture.detectChanges();
    (el.querySelector('[data-action="rescan-selected"] button') as HTMLButtonElement).click();
    const rescan = http.expectOne('/api/vulnerabilities/affected/rescan');
    expect(rescan.request.body).toEqual({ assetIds: ['a1'] });
    rescan.flush({ jobs: [], skipped: [] });
    http.verify();
  });
});

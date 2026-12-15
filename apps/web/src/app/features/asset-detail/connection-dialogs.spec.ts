import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import type { Asset, Permission } from '@infraward/shared-types';
import { MessageService } from '@openng/optimus-ui/api';
import { of } from 'rxjs';
import { ConnectionApi } from '../../core/api/connection-api';
import { AuthService } from '../../core/auth/auth.service';
import { DuplicateMerge } from './connection-dialogs';

interface MergeInternals {
  hostKeyChanged(): boolean;
  canSave(): boolean;
  confirmName: { set(v: string): void };
  save(): Promise<void>;
}

const ORIGINAL = { id: 'orig-1', name: 'web-01' };

function duplicate(hostKeyFingerprint: string, duplicateOfHostKey: string): Asset {
  return {
    id: 'dup-1',
    name: 'web-01-bis',
    status: 'active',
    connection: { host: '192.0.2.66', port: 22, user: 'inventory' },
    hostKeyFingerprint,
    duplicateOfId: ORIGINAL.id,
    duplicateOfHostKey,
  } as unknown as Asset;
}

describe('DuplicateMerge (unir un duplicado con su original, issue #9)', () => {
  let merge: ReturnType<typeof vi.fn>;

  function render(asset: Asset, permissions: Permission[]) {
    merge = vi.fn(() => of({ originalId: ORIGINAL.id, retiredId: asset.id, collectJobId: 'j1' }));
    TestBed.configureTestingModule({
      imports: [DuplicateMerge],
      providers: [
        provideRouter([]),
        MessageService,
        { provide: ConnectionApi, useValue: { mergeIntoOriginal: merge } },
        { provide: AuthService, useValue: { can: (p: Permission) => permissions.includes(p) } },
      ],
    });
    const fixture = TestBed.createComponent(DuplicateMerge);
    fixture.componentRef.setInput('asset', asset);
    fixture.componentRef.setInput('original', ORIGINAL);
    fixture.detectChanges();
    vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    return fixture.componentInstance as unknown as MergeInternals;
  }

  it('misma host key: basta con assets.write y no pide el nombre', async () => {
    const c = render(duplicate('SHA256:a', 'SHA256:a'), ['assets.write']);
    expect(c.hostKeyChanged()).toBe(false);
    expect(c.canSave()).toBe(true);
    await c.save();
    expect(merge).toHaveBeenCalledWith('dup-1', {});
  });

  it('host key distinta: sin assets.host_key no se puede unir', () => {
    const c = render(duplicate('SHA256:b', 'SHA256:a'), ['assets.write']);
    expect(c.hostKeyChanged()).toBe(true);
    c.confirmName.set(ORIGINAL.name);
    expect(c.canSave()).toBe(false);
  });

  it('host key distinta: el admin tiene que escribir el nombre del original', async () => {
    const c = render(duplicate('SHA256:b', 'SHA256:a'), ['assets.write', 'assets.host_key']);
    expect(c.canSave()).toBe(false);
    c.confirmName.set('otro');
    expect(c.canSave()).toBe(false);
    c.confirmName.set(` ${ORIGINAL.name} `);
    expect(c.canSave()).toBe(true);
    await c.save();
    expect(merge).toHaveBeenCalledWith('dup-1', { confirmName: ORIGINAL.name });
  });
});

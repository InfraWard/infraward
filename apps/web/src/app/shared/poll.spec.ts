import { of, defer } from 'rxjs';
import { pollWhile, whenVisible } from './poll';

describe('pollWhile', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('repite mientras haya trabajo pendiente y luego para', async () => {
    const answers = [2, 1, 0, 5];
    let calls = 0;
    const seen: number[] = [];
    let done = false;
    pollWhile(
      () => defer(() => of(answers[calls++]!)),
      (n) => n > 0,
      3000,
    ).subscribe({ next: (n) => seen.push(n), complete: () => (done = true) });

    expect(seen).toEqual([2]);
    await vi.advanceTimersByTimeAsync(3000);
    expect(seen).toEqual([2, 1]);
    await vi.advanceTimersByTimeAsync(3000);
    expect(seen).toEqual([2, 1, 0]);
    expect(done).toBe(true);
    // Sin trabajo pendiente no vuelve a pedir.
    await vi.advanceTimersByTimeAsync(30_000);
    expect(calls).toBe(3);
  });

  it('con la pestaña oculta no pide hasta que vuelve a estar a la vista', async () => {
    let state: DocumentVisibilityState = 'visible';
    const doc = document;
    const spy = vi.spyOn(doc, 'visibilityState', 'get').mockImplementation(() => state);
    let calls = 0;
    pollWhile(() => defer(() => of(++calls)), () => true, 3000, doc).subscribe();
    expect(calls).toBe(1);
    state = 'hidden';
    await vi.advanceTimersByTimeAsync(30_000);
    expect(calls).toBe(1);
    state = 'visible';
    doc.dispatchEvent(new Event('visibilitychange'));
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toBe(2);
    await vi.advanceTimersByTimeAsync(3000);
    expect(calls).toBe(3);
    spy.mockRestore();
  });

  it('whenVisible emite al momento si la pestaña está a la vista', () => {
    let seen = 0;
    whenVisible().subscribe(() => seen++);
    expect(seen).toBe(1);
  });
});

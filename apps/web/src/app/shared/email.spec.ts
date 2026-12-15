import { isEmail } from './email';

describe('isEmail', () => {
  it('acepta lo mismo que la expresión regular anterior', () => {
    for (const v of ['a@b.c', 'ana@example.com', 'a.b@c.d.e', 'a@.b.c', 'a@b..c', 'a@b.c.', 'ñ@ñ.ñ'])
      expect(isEmail(v), v).toBe(true);
    for (const v of ['', 'a', 'a@b', 'a@.b', 'a@b.', '@b.c', 'a@@b.c', 'a@b@c.d', 'a b@c.d', 'a@b .c', 'a@b.c\n'])
      expect(isEmail(v), v).toBe(false);
  });

  it('es lineal con dominios largos que no acaban bien', () => {
    const value = `a@${'a.'.repeat(50_000)} `;
    const start = performance.now();
    expect(isEmail(value)).toBe(false);
    expect(performance.now() - start).toBeLessThan(200);
  });
});

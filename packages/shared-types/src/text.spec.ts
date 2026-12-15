import { describe, expect, it } from 'vitest';
import { trimChar, trimEndChar, trimStartChar } from './text.js';

// Los mismos casos que cubrían las expresiones regulares a las que sustituyen.
const CASES = ['', '/', '///', 'a', '/a', 'a/', '//a//', 'a/b', '/a/b/', 'https://x.example//', ' / '];

describe('trimEndChar', () => {
  it('quita solo lo del final, como replace(/\\/+$/, "")', () => {
    expect(CASES.map((v) => trimEndChar(v, '/'))).toEqual([
      '', '', '', 'a', '/a', 'a', '//a', 'a/b', '/a/b', 'https://x.example', ' / ',
    ]);
    expect(trimEndChar('abc==', '=')).toBe('abc');
    expect(trimEndChar('a=b=', '=')).toBe('a=b');
  });

  it('es lineal con muchas repeticiones que no llegan al final', () => {
    const value = `${'/'.repeat(200_000)}x`;
    const start = performance.now();
    expect(trimEndChar(value, '/')).toBe(value);
    expect(performance.now() - start).toBeLessThan(200);
  });
});

describe('trimStartChar', () => {
  it('quita solo lo del principio, como replace(/^\\/+/, "")', () => {
    expect(CASES.map((v) => trimStartChar(v, '/'))).toEqual([
      '', '', '', 'a', 'a', 'a/', 'a//', 'a/b', 'a/b/', 'https://x.example//', ' / ',
    ]);
  });
});

describe('trimChar', () => {
  it('quita por los dos lados, como replace(/^\\/+|\\/+$/g, "")', () => {
    expect(CASES.map((v) => trimChar(v, '/'))).toEqual([
      '', '', '', 'a', 'a', 'a', 'a', 'a/b', 'a/b', 'https://x.example', ' / ',
    ]);
  });
});

import { describe, expect, it } from 'vitest';
import { compareApk, compareDeb, compareRpm, inRange } from './versions.js';

const sign = (n: number) => Math.sign(n) + 0;

describe('compareDeb (dpkg)', () => {
  it.each([
    ['1.0', '1.0', 0],
    ['1.0', '1.1', -1],
    ['1.10', '1.9', 1],
    ['1.0~rc1', '1.0', -1],
    ['1.0~rc1', '1.0~rc2', -1],
    ['1.0', '1.0+b1', -1],
    ['1:0.9', '2.0', 1],
    ['2.0-1', '2.0-1ubuntu1', -1],
    ['2.0-1ubuntu1', '2.0-1ubuntu1.1', -1],
    ['3.0.13-0ubuntu3.4', '3.0.13-0ubuntu3.10', -1],
    ['6.8.0-45.45', '6.8.0-50.50', -1],
    ['1.2.3', '1.2.3-0', 0],
    ['1.0a', '1.0+', -1],
    ['0~', '0', -1],
  ])('%s vs %s → %i', (a, b, expected) => {
    expect(sign(compareDeb(a, b))).toBe(expected);
    expect(sign(compareDeb(b, a))).toBe(-expected + 0);
  });
});

describe('compareRpm (rpmvercmp)', () => {
  it.each([
    ['1.0', '1.0', 0],
    ['1.0', '1.0.1', -1],
    ['2.10', '2.9', 1],
    ['1.0a', '1.0', 1],
    ['1.0', '1.0~rc1', 1],
    ['1.0~rc1', '1.0~rc2', -1],
    ['1.0^', '1.0', 1],
    ['1.0^git1', '1.0.1', -1],
    ['1a', '1.0', -1],
    ['1:1.0-1', '2.0-1', 1],
    ['3.0.7-27.el9', '3.0.7-28.el9', -1],
    ['5.14.0-427.13.1.el9_4', '5.14.0-427.20.1.el9_4', -1],
    ['1.0-1', '1.0', 0],
  ])('%s vs %s → %i', (a, b, expected) => {
    expect(sign(compareRpm(a, b))).toBe(expected);
    expect(sign(compareRpm(b, a))).toBe(-expected + 0);
  });
});

describe('compareApk', () => {
  it.each([
    ['1.2.3-r0', '1.2.3-r1', -1],
    ['1.2.3-r9', '1.2.4-r0', -1],
    ['3.3.2-r0', '3.3.10-r0', -1],
    ['1.0_rc1-r0', '1.0-r0', -1],
    ['1.0_alpha1', '1.0_beta1', -1],
    ['1.0_p1', '1.0', 1],
    ['1.0a', '1.0b', -1],
    ['1.0', '1.0.1', -1],
  ])('%s vs %s → %i', (a, b, expected) => {
    expect(sign(compareApk(a, b))).toBe(expected);
    expect(sign(compareApk(b, a))).toBe(-expected + 0);
  });
});

describe('inRange', () => {
  it('fixed: afectadas las anteriores a la corregida', () => {
    expect(inRange('deb', '6.8.0-45.45', { fixed: '6.8.0-50.50' })).toBe(true);
    expect(inRange('deb', '6.8.0-50.50', { fixed: '6.8.0-50.50' })).toBe(false);
  });

  it('introduced y last_affected', () => {
    const range = { introduced: '2.0', lastAffected: '2.4-1' };
    expect(inRange('deb', '1.9', range)).toBe(false);
    expect(inRange('deb', '2.4-1', range)).toBe(true);
    expect(inRange('deb', '2.4-2', range)).toBe(false);
  });

  it('introduced 0 o vacío y sin arreglo: todas', () => {
    expect(inRange('rpm', '1.0-1.el9', { introduced: '0' })).toBe(true);
    expect(inRange('apk', '1.0-r0', {})).toBe(true);
  });
});

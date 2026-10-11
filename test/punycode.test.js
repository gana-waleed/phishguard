import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { punycodeDecode, punycodeToUnicode } from '../src/phishguard.js';

const cp = (...points) => String.fromCodePoint(...points);

describe('punycodeDecode: RFC 3492 section 7.1 sample strings', () => {
  const samples = [
    [
      '(A) Arabic (Egyptian)',
      'egbpdaj6bu4bxfgehfvwxn',
      cp(0x644, 0x64a, 0x647, 0x645, 0x627, 0x628, 0x62a, 0x643, 0x644, 0x645, 0x648, 0x634, 0x639, 0x631, 0x628, 0x64a, 0x61f),
    ],
    ['(B) Chinese (simplified)', 'ihqwcrb4cv8a8dqg056pqjye', cp(0x4ed6, 0x4eec, 0x4e3a, 0x4ec0, 0x4e48, 0x4e0d, 0x8bf4, 0x4e2d, 0x6587)],
    ['(C) Chinese (traditional)', 'ihqwctvzc91f659drss3x8bo0yb', cp(0x4ed6, 0x5011, 0x7232, 0x4ec0, 0x9ebd, 0x4e0d, 0x8aaa, 0x4e2d, 0x6587)],
    [
      '(D) Czech (mixed case basic code points are preserved)',
      'Proprostnemluvesky-uyb24dma41a',
      cp(0x50, 0x72, 0x6f, 0x10d, 0x70, 0x72, 0x6f, 0x73, 0x74, 0x11b, 0x6e, 0x65, 0x6d, 0x6c, 0x75, 0x76, 0xed, 0x10d, 0x65, 0x73, 0x6b, 0x79),
    ],
    [
      '(E) Hebrew',
      '4dbcagdahymbxekheh6e0a7fei0b',
      cp(0x5dc, 0x5de, 0x5d4, 0x5d4, 0x5dd, 0x5e4, 0x5e9, 0x5d5, 0x5d8, 0x5dc, 0x5d0, 0x5de, 0x5d3, 0x5d1, 0x5e8, 0x5d9, 0x5dd, 0x5e2, 0x5d1, 0x5e8, 0x5d9, 0x5ea),
    ],
    ['(J) Spanish', 'PorqunopuedensimplementehablarenEspaol-fmd56a', `Porqu${cp(0xe9)}nopuedensimplementehablarenEspa${cp(0xf1)}ol`],
    ['(L) Japanese with Latin', '3B-ww4c5e180e575a65lsy2b', cp(0x33, 0x5e74, 0x42, 0x7d44, 0x91d1, 0x516b, 0x5148, 0x751f)],
    ['(R) Japanese', 'd9juau41awczczp', cp(0x305d, 0x306e, 0x30b9, 0x30d4, 0x30fc, 0x30c9, 0x3067)],
    ['(S) ASCII only: the last "-" is the delimiter', '-> $1.00 <--', '-> $1.00 <-'],
  ];

  for (const [name, encoded, expected] of samples) {
    test(name, () => assert.equal(punycodeDecode(encoded), expected));
  }

  test('münchen (the classic short example)', () => {
    assert.equal(punycodeDecode('mnchen-3ya'), `m${cp(0xfc)}nchen`);
  });

  test('decoding is case-insensitive for the encoded digits', () => {
    assert.equal(punycodeDecode('MNCHEN-3YA'), `M${cp(0xfc)}NCHEN`);
  });
});

describe('punycodeDecode: malformed input throws RangeError', () => {
  test('truncated delta', () => assert.throws(() => punycodeDecode('mnchen-9'), RangeError));
  test('invalid digit character', () => assert.throws(() => punycodeDecode('abc-!!'), RangeError));
  test('non-ASCII in the basic section', () => assert.throws(() => punycodeDecode(`m${cp(0xfc)}-abc`), RangeError));
  test('overflow', () => assert.throws(() => punycodeDecode('9'.repeat(40)), RangeError));
});

describe('punycodeToUnicode', () => {
  test('decodes only xn-- labels', () => {
    assert.equal(punycodeToUnicode('xn--mnchen-3ya.de'), `m${cp(0xfc)}nchen.de`);
    assert.equal(punycodeToUnicode('www.xn--pypal-4ve.test'), `www.p${cp(0x430)}ypal.test`);
  });

  test('Egyptian IDN: مثال.مصر', () => {
    assert.equal(punycodeToUnicode('xn--mgbh0fb.xn--wgbh1c'), `${cp(0x645, 0x62b, 0x627, 0x644)}.${cp(0x645, 0x635, 0x631)}`);
  });

  test('leaves ASCII hostnames untouched', () => {
    assert.equal(punycodeToUnicode('mail.google.com'), 'mail.google.com');
  });

  test('never throws: an invalid label is returned unchanged', () => {
    assert.equal(punycodeToUnicode('xn--mnchen-9.example'), 'xn--mnchen-9.example');
  });
});

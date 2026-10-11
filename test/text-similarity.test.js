import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { editDistance, latinLookalike, scriptsOf, skeleton } from '../src/phishguard.js';

const cp = (...points) => String.fromCodePoint(...points);
const CYRILLIC_APPLE = cp(0x430, 0x440, 0x440, 0x4cf, 0x435); // аррӏе
const PAYPAL_WITH_CYRILLIC_A = `p${cp(0x430)}ypal`;

describe('editDistance (Damerau-Levenshtein, optimal string alignment)', () => {
  const cases = [
    ['', '', 0],
    ['', 'abc', 3],
    ['abc', 'abc', 0],
    ['kitten', 'sitting', 3], // the textbook example
    ['ab', 'ba', 1], // adjacent swap = one edit
    ['google', 'goolge', 1],
    ['paypal', 'paypa1', 1],
    ['google', 'g00gle', 2],
    ['microsoft', 'rnicrosoft', 2], // "m" → "rn" is substitute + insert
    ['github', 'gitlab', 2],
    // OSA cannot edit a substring twice, so "ca" → "abc" costs 3 (true Damerau-Levenshtein says 2).
    ['ca', 'abc', 3],
  ];
  for (const [a, b, expected] of cases) {
    test(`${JSON.stringify(a)} ↔ ${JSON.stringify(b)} = ${expected}`, () => {
      assert.equal(editDistance(a, b), expected);
      assert.equal(editDistance(b, a), expected, 'distance must be symmetric');
    });
  }

  test('counts code points, not UTF-16 units', () => {
    assert.equal(editDistance(PAYPAL_WITH_CYRILLIC_A, 'paypal'), 1);
    assert.equal(editDistance(cp(0x1f600), cp(0x1f601)), 1); // astral characters are one unit each
  });
});

describe('skeleton (homoglyph normalisation)', () => {
  const lookalikes = [
    ['paypa1', 'paypal'],
    ['rnicrosoft', 'microsoft'],
    ['g00gle', 'google'],
    ['vvhatsapp', 'whatsapp'],
    ['lnstagram', 'instagram'],
    ['app1e', 'apple'],
    [CYRILLIC_APPLE, 'apple'],
    [PAYPAL_WITH_CYRILLIC_A, 'paypal'],
    [`${cp(0xe0)}pple`, 'apple'], // àpple: accents are stripped
  ];
  for (const [fake, real] of lookalikes) {
    test(`${JSON.stringify(fake)} looks like ${real}`, () => assert.equal(skeleton(fake), skeleton(real)));
  }

  test('different words keep different skeletons', () => {
    assert.notEqual(skeleton('gitlab'), skeleton('github'));
    assert.notEqual(skeleton('example'), skeleton('google'));
  });
});

describe('latinLookalike', () => {
  test('maps only non-Latin look-alikes, for display', () => {
    assert.equal(latinLookalike(CYRILLIC_APPLE), 'apple');
    assert.equal(latinLookalike('paypa1'), 'paypa1'); // ASCII is left alone
    assert.equal(latinLookalike(`m${cp(0xfc)}nchen`), `m${cp(0xfc)}nchen`); // real Latin letters too
  });
});

describe('scriptsOf', () => {
  test('ASCII is Latin', () => assert.deepEqual(scriptsOf('paypal'), ['Latin']));
  test('digits and hyphens belong to no script', () => assert.deepEqual(scriptsOf('123-456'), []));
  test('Latin + Cyrillic', () => assert.deepEqual(scriptsOf(PAYPAL_WITH_CYRILLIC_A), ['Latin', 'Cyrillic']));
  test('all Cyrillic', () => assert.deepEqual(scriptsOf(CYRILLIC_APPLE), ['Cyrillic']));
  test('Arabic', () => assert.deepEqual(scriptsOf(cp(0x645, 0x635, 0x631)), ['Arabic']));
  test('Japanese mixes Han and Latin', () => assert.deepEqual(scriptsOf(cp(0x33, 0x5e74, 0x42, 0x7d44)), ['Han', 'Latin']));
});

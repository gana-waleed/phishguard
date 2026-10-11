/**
 * The analyzer handles hostile input, so it must never crash and never take
 * unbounded time (no ReDoS, no quadratic blow-ups).
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, LIMITS } from '../src/phishguard.js';

/** Small deterministic pseudo-random generator (LCG), so failures are reproducible. */
function makeRandom(seed) {
  let state = seed;
  return () => {
    state = (state * 1103515245 + 12345) % 2147483648;
    return state / 2147483648;
  };
}

const PIECES = [
  'a', 'x', '-', '.', '/', '\\', ':', '@', '%', '0', '[', ']', '?', '#', '=', ' ', '\t',
  String.fromCodePoint(0x430), String.fromCodePoint(0x202e), String.fromCodePoint(0x200b), 'ü', String.fromCodePoint(0x5e74),
  'http://', 'https://', 'xn--', 'javascript:', 'data:', 'www.', '.com', '.co.uk', '.github.io', 'paypal', 'g00gle', '0x', '%25', '::1',
];

describe('robustness', () => {
  test('never throws on 5,000 random URL-ish strings, and the score stays in 0-100', () => {
    const random = makeRandom(2027);
    for (let n = 0; n < 5000; n++) {
      let input = '';
      const length = Math.floor(random() * 12);
      for (let i = 0; i < length; i++) input += PIECES[Math.floor(random() * PIECES.length)];
      const result = analyzeUrl(input);
      assert.ok(result.score >= 0 && result.score <= 100, JSON.stringify(input));
      assert.ok(['low', 'medium', 'high'].includes(result.verdict));
    }
  });

  test(`input longer than ${LIMITS.maxInputLength} characters is refused (fail closed)`, () => {
    const result = analyzeUrl(`https://example.com/${'a'.repeat(LIMITS.maxInputLength)}`);
    assert.deepEqual(result.findings.map((f) => f.id), ['unparseable']);
    assert.equal(result.verdict, 'high');
  });

  test('worst-case inputs just under the limit stay fast', () => {
    const near = LIMITS.maxInputLength - 100;
    const inputs = [
      `http://${'a'.repeat(near)}@x.example/`, // long userinfo (regex backtracking)
      `http://${'a'.repeat(near)}.example/`, // long label (edit distance)
      `https://${'a.'.repeat(near / 2)}example/`, // thousands of labels (suffix lookup)
      `https://example.com/${'%41'.repeat(near / 3)}`,
    ];
    for (const input of inputs) {
      const start = performance.now();
      analyzeUrl(input);
      const ms = performance.now() - start;
      assert.ok(ms < 1000, `${input.slice(0, 30)}… took ${ms.toFixed(0)} ms`); // generous bound: typical is a few ms
    }
  });
});

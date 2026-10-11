import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, DEFAULT_PROTECTED_DOMAINS, scoreFindings, verdictFor, VERDICT_THRESHOLDS } from '../src/phishguard.js';

/** @param {number} weight */
const fakeFinding = (weight) => ({ id: 'x', severity: /** @type {const} */ ('low'), weight, title: '', explanation: '' });

describe('verdict thresholds', () => {
  test('documented thresholds', () => {
    assert.deepEqual(VERDICT_THRESHOLDS, { medium: 25, high: 55 });
  });

  const cases = [
    [0, 'low'],
    [24, 'low'],
    [25, 'medium'],
    [54, 'medium'],
    [55, 'high'],
    [100, 'high'],
  ];
  for (const [score, verdict] of cases) {
    test(`score ${score} → ${verdict}`, () => assert.equal(verdictFor(/** @type {number} */ (score)), verdict));
  }
});

describe('scoreFindings', () => {
  test('is the sum of weights', () => assert.equal(scoreFindings([fakeFinding(10), fakeFinding(15)]), 25));
  test('is capped at 100', () => assert.equal(scoreFindings([fakeFinding(80), fakeFinding(80)]), 100));
  test('never goes below 0', () => assert.equal(scoreFindings([fakeFinding(10), fakeFinding(-30)]), 0));
  test('no findings → 0', () => assert.equal(scoreFindings([]), 0));
});

describe('analyzeUrl scoring', () => {
  test('stacked signals are capped at 100', () => {
    const result = analyzeUrl('http://www.paypal.com@paypal.com.secure-login-update.xyz:8080/paypal/verify/invoice.pdf.exe');
    assert.equal(result.score, 100);
    assert.equal(result.verdict, 'high');
    const total = result.findings.reduce((sum, f) => sum + f.weight, 0);
    assert.ok(total > 100, 'the raw sum is larger; the cap is what keeps it at 100');
  });

  test('score always equals the clamped sum of the finding weights (no hidden logic)', () => {
    for (const url of ['https://example.com/', 'paypa1.com', 'http://3232235777/', 'https://mail.google.com/', 'javascript:alert(1)']) {
      const result = analyzeUrl(url);
      assert.equal(result.score, scoreFindings(result.findings), url);
      assert.equal(result.verdict, verdictFor(result.score), url);
    }
  });

  test('findings are sorted from heaviest to lightest', () => {
    const { findings } = analyzeUrl('http://paypal.com.account-verify.example/signin');
    const weights = findings.map((f) => f.weight);
    assert.deepEqual(weights, [...weights].sort((a, b) => b - a));
  });

  test('is deterministic, and options do not leak between calls', () => {
    const urls = ['https://example.com/', 'http://paypal.com.account-verify.example/signin', 'https://xn--pypal-4ve.test/', 'http://3232235777/'];
    for (const url of urls) assert.deepEqual(analyzeUrl(url), analyzeUrl(url));
    analyzeUrl('https://example.com/', { protectedDomains: ['example.com'], abusedTlds: ['com'] });
    assert.deepEqual(analyzeUrl('https://example.com/').findings, []);
  });

  test('result has exactly the documented shape', () => {
    const result = analyzeUrl('http://paypa1.test/login');
    assert.deepEqual(Object.keys(result).sort(), ['findings', 'hostname', 'input', 'normalizedUrl', 'registeredDomain', 'score', 'verdict']);
    for (const f of result.findings) {
      assert.deepEqual(Object.keys(f).sort(), ['explanation', 'id', 'severity', 'title', 'weight']);
      assert.ok(['info', 'low', 'medium', 'high'].includes(f.severity));
      assert.equal(typeof f.weight, 'number');
      assert.ok(f.title.length > 0 && f.explanation.length > 0);
    }
  });
});

describe('trusted protected domains score low', () => {
  for (const domain of DEFAULT_PROTECTED_DOMAINS) {
    test(domain, () => {
      for (const url of [`https://${domain}/`, `https://www.${domain}/`, `${domain}`]) {
        const result = analyzeUrl(url);
        assert.equal(result.score, 0, url);
        assert.equal(result.verdict, 'low', url);
      }
    });
  }

  test('real login pages of protected domains stay low', () => {
    for (const url of ['https://accounts.google.com/signin', 'https://www.paypal.com/signin', 'https://github.com/login']) {
      assert.equal(analyzeUrl(url).verdict, 'low', url);
    }
  });
});

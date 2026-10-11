/**
 * Crafted benign vs suspicious fixtures (see test/fixtures/urls.json).
 *
 * These are a regression net, not an evaluation: the author wrote them to
 * exercise the checks, so passing says nothing about real-world accuracy.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyzeUrl } from '../src/phishguard.js';

const fixtures = JSON.parse(readFileSync(new URL('./fixtures/urls.json', import.meta.url), 'utf8'));

describe('crafted fixtures', () => {
  test('there are enough fixtures to be meaningful', () => {
    assert.ok(fixtures.benign.length >= 20);
    assert.ok(fixtures.suspicious.length >= 20);
  });

  describe('benign URLs score low', () => {
    for (const url of fixtures.benign) {
      test(url, () => {
        const { verdict, score, findings } = analyzeUrl(url);
        assert.equal(verdict, 'low', `score ${score}: ${findings.map((f) => f.id).join(', ')}`);
      });
    }
  });

  describe('suspicious URLs score medium or high', () => {
    for (const url of fixtures.suspicious) {
      test(url, () => {
        const { verdict, score, findings } = analyzeUrl(url);
        assert.notEqual(verdict, 'low', `score ${score}: ${findings.map((f) => f.id).join(', ')}`);
      });
    }
  });
});

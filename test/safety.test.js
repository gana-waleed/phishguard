/**
 * Static guards for the project's promises:
 *  - the core is a pure module that runs in browsers and Node (no imports,
 *    no environment-specific globals) and never touches the network;
 *  - the demo never turns untrusted text into HTML or links, and ships a
 *    strict Content Security Policy;
 *  - demo examples never point at real, possibly malicious, sites.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { analyzeUrl } from '../src/phishguard.js';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

/**
 * Remove comments so the guards check code, not prose. Block comments go
 * first. A "//" comment only counts when it is not part of "http://".
 */
const code = (source) => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

describe('core module (src/phishguard.js)', () => {
  const source = code(read('src/phishguard.js'));

  test('has no imports, so it runs unchanged in the browser and in Node', () => {
    assert.doesNotMatch(source, /^\s*import\s/m);
    assert.doesNotMatch(source, /\brequire\(/);
    assert.doesNotMatch(source, /\bimport\(/);
  });

  test('uses no Node-only or browser-only globals', () => {
    for (const pattern of [/\bprocess\.\w/, /\bBuffer\b/, /\b__dirname\b/, /\bdocument\.\w/, /\bwindow\.\w/, /\bnavigator\.\w/, /localStorage/]) {
      assert.doesNotMatch(source, pattern);
    }
  });

  test('is static: no network APIs', () => {
    for (const pattern of [/\bfetch\(/, /XMLHttpRequest/, /WebSocket/, /EventSource/, /sendBeacon/, /\bnew Image\(/]) {
      assert.doesNotMatch(source, pattern);
    }
  });
});

describe('demo page', () => {
  const html = read('demo/index.html');
  const script = code(read('demo/demo.js'));

  test('declares a strict Content Security Policy', () => {
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)?.[1] ?? '';
    for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'"]) {
      assert.ok(csp.includes(directive), `CSP is missing ${directive}`);
    }
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|\*/);
  });

  test('has no inline scripts, inline styles or inline event handlers', () => {
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/);
    assert.doesNotMatch(html, /\sstyle=/);
    assert.doesNotMatch(html, /\son[a-z]+=/i);
    assert.doesNotMatch(html, /<style/);
  });

  test('demo.js writes untrusted text only through textContent', () => {
    for (const pattern of [/innerHTML/, /outerHTML/, /insertAdjacentHTML/, /document\.write/, /\beval\(/, /new Function/, /createElement\(['"]a['"]\)/, /\.href\s*=/, /setAttribute\(['"](href|src|style)/]) {
      assert.doesNotMatch(script, pattern);
    }
    assert.match(script, /textContent/);
  });

  test('the page itself contains no links', () => {
    assert.doesNotMatch(html, /<a\s/i);
  });

  test('every example uses a reserved name, a known-benign site, a private IP, or has no host', () => {
    const examples = [...html.matchAll(/data-url="([^"]*)"/g)].map((m) => m[1].replace(/&amp;/g, '&'));
    assert.ok(examples.length >= 8, 'expected a good set of examples');
    const knownBenign = new Set(['example.com', 'google.com']);
    for (const url of examples) {
      const { hostname, registeredDomain } = analyzeUrl(url);
      const ok =
        hostname === null ||
        /\.(example|test)$/.test(hostname) ||
        knownBenign.has(registeredDomain ?? '') ||
        /^(10|127|192\.168)\./.test(hostname);
      assert.ok(ok, `example ${url} might point at a real site`);
    }
  });
});

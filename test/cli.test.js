import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeUrl } from '../src/phishguard.js';

const CLI = fileURLToPath(new URL('../bin/phishguard.js', import.meta.url));

/** Run the CLI without a TTY and with colours disabled. */
function run(...args) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe('CLI', () => {
  test('--json prints exactly what analyzeUrl returns', () => {
    const url = 'http://paypal.com.account-verify.example/signin';
    const { code, stdout } = run(url, '--json');
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(stdout), analyzeUrl(url));
  });

  test('text report shows score, verdict and explanations', () => {
    const { code, stdout } = run('http://3232235777/');
    assert.equal(code, 0);
    assert.match(stdout, /Risk score\s+55\/100/);
    assert.match(stdout, /HIGH RISK/);
    assert.match(stdout, /192\.168\.1\.1/);
    assert.doesNotMatch(stdout, /\x1b\[/, 'no colour codes when NO_COLOR is set / not a TTY');
  });

  test('untrusted input cannot inject terminal escape sequences', () => {
    const { stdout } = run('http://evil.example/\x1b[2J\x1b[31mgotcha');
    assert.doesNotMatch(stdout, /\x1b/);
    assert.match(stdout, /\\u\{1b\}/);
  });

  test('--json output stays valid JSON and escapes bidi controls', () => {
    const url = `https://example.com/a${String.fromCodePoint(0x202e)}fdp.exe`;
    const { stdout } = run('--json', url);
    assert.doesNotMatch(stdout, /\u{202e}/u);
    assert.equal(JSON.parse(stdout).input, url);
  });

  test('"--" allows URLs that start with "-"', () => {
    const { code, stdout } = run('--json', '--', '-example.com');
    assert.equal(code, 0);
    assert.equal(JSON.parse(stdout).input, '-example.com');
  });

  test('usage errors exit with code 2', () => {
    assert.equal(run().code, 2);
    assert.equal(run('a.example', 'b.example').code, 2);
    assert.equal(run('--bogus', 'a.example').code, 2);
  });

  test('--help exits 0', () => {
    const { code, stdout } = run('--help');
    assert.equal(code, 0);
    assert.match(stdout, /Usage:/);
  });
});

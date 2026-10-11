/**
 * One positive and at least one negative case for every check.
 * Tests only use reserved names (.example, .test), harmless addresses, or
 * strings that are never opened. The analyzer itself never fetches anything.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, WEIGHTS } from '../src/phishguard.js';

const cp = (...points) => String.fromCodePoint(...points);

/** The finding with this id, or undefined. */
const findingOf = (input, id, options) => analyzeUrl(input, options).findings.find((f) => f.id === id);

/** Assert each URL produces the finding and returns it (for the first URL). */
function expectFinding(id, urls, options) {
  for (const url of urls) assert.ok(findingOf(url, id, options), `expected "${id}" for ${JSON.stringify(url)}`);
  return /** @type {import('../src/phishguard.js').Finding} */ (findingOf(urls[0], id, options));
}

function expectNoFinding(id, urls, options) {
  for (const url of urls) assert.equal(findingOf(url, id, options), undefined, `did not expect "${id}" for ${JSON.stringify(url)}`);
}

describe('input parsing', () => {
  test('unparseable input fails closed (high)', () => {
    for (const input of ['', '   ', 'http://a b.com', 'http://', /** @type {any} */ (42)]) {
      const result = analyzeUrl(input);
      assert.deepEqual(result.findings.map((f) => f.id), ['unparseable'], String(input));
      assert.equal(result.verdict, 'high');
      assert.equal(result.normalizedUrl, null);
    }
  });

  test('negative: a normal URL parses', () => expectNoFinding('unparseable', ['https://example.com/']));

  test('javascript:, data: and vbscript: are high risk', () => {
    const inputs = ['javascript:alert(1)', 'JavaScript:alert(1)', 'java\tscript:alert(1)', 'java\nscript:alert(1)', '  data:text/html,<h1>hi</h1>', 'vbscript:msgbox(1)'];
    for (const input of inputs) {
      const result = analyzeUrl(input);
      assert.equal(result.findings[0].id, 'dangerous-scheme', JSON.stringify(input));
      assert.equal(result.score, 100);
      assert.equal(result.verdict, 'high');
    }
  });

  test('negative: "javascript:" inside a path is not a scheme', () => {
    expectNoFinding('dangerous-scheme', ['https://example.com/javascript:alert(1)']);
  });

  test('a missing scheme is assumed to be http:// and noted (info, weight 0)', () => {
    const f = expectFinding('no-scheme', ['example.com', 'localhost:3000/admin', '//example.com/path']);
    assert.equal(f.severity, 'info');
    assert.equal(f.weight, 0);
    assert.equal(analyzeUrl('example.com').normalizedUrl, 'http://example.com/');
    assert.equal(analyzeUrl('localhost:3000').hostname, 'localhost');
  });

  test('negative: explicit schemes are not "assumed"', () => expectNoFinding('no-scheme', ['https://example.com', 'http://example.com']));
});

describe('scheme checks', () => {
  test('not-https', () => expectFinding('not-https', ['http://example.com/']));
  test('negative: https, and assumed schemes are not penalised', () => expectNoFinding('not-https', ['https://example.com/', 'example.com']));

  test('unusual-scheme', () => expectFinding('unusual-scheme', ['ftp://files.example/report', 'mailto:someone@example.com']));
  test('negative: http(s) are not unusual', () => expectNoFinding('unusual-scheme', ['https://example.com/', 'http://example.com/']));
});

describe('invisible-characters', () => {
  test('right-to-left override and zero-width space', () => {
    const f = expectFinding('invisible-characters', [`https://example.com/a${cp(0x202e)}fdp.exe`, `https://pay${cp(0x200b)}pal.test/`]);
    assert.match(f.explanation, /U\+202E/);
  });
  test('negative: ordinary text', () => expectNoFinding('invisible-characters', ['https://example.com/a-b_c']));
});

describe('userinfo ("@" trick)', () => {
  test('a decoy that looks like a domain is weighted higher', () => {
    const f = expectFinding('userinfo', ['https://www.google.com@login-verify.example/']);
    assert.equal(f.weight, WEIGHTS.userinfoLooksLikeDomain);
    assert.match(f.explanation, /login-verify\.example/);
    assert.equal(analyzeUrl('https://www.google.com@login-verify.example/').hostname, 'login-verify.example');
  });
  test('plain username', () => assert.equal(expectFinding('userinfo', ['http://user:pass@example.com/']).weight, WEIGHTS.userinfo));
  test('negative: "@" in the path is harmless', () => expectNoFinding('userinfo', ['https://example.com/@someone', 'https://example.com/?email=a@b.example']));
});

describe('encoded-hostname', () => {
  test('percent-encoded letters in the host', () => {
    expectFinding('encoded-hostname', ['http://%65xample.com/']);
    assert.equal(analyzeUrl('http://%65xample.com/').hostname, 'example.com');
  });
  test('negative: encoding in the path only', () => expectNoFinding('encoded-hostname', ['https://example.com/a%20b']));
});

describe('punycode', () => {
  test('shows the decoded Unicode form', () => {
    const f = expectFinding('punycode', ['https://xn--mnchen-3ya.example/', 'https://münchen.example/']);
    assert.match(f.title, /münchen\.example/);
  });
  test('negative: ASCII domains', () => expectNoFinding('punycode', ['https://example.com/']));
});

describe('mixed-script and confusable-label', () => {
  test('Latin + Cyrillic in one label is high severity', () => {
    const f = expectFinding('mixed-script', ['https://xn--pypal-4ve.test/', `https://p${cp(0x430)}ypal.test/`]);
    assert.equal(f.severity, 'high');
    assert.match(f.explanation, /Latin and Cyrillic/);
    assert.match(f.explanation, /“paypal”/);
  });

  test('a label written entirely in look-alike Cyrillic shows what it imitates', () => {
    const f = expectFinding('confusable-label', ['https://xn--80ak6aa92e.test/']);
    assert.match(f.title, /“apple”/);
  });

  const legitimate = [
    'https://münchen.example/', // Latin with an accent
    `https://${cp(0x33, 0x5e74, 0x42, 0x7d44, 0x91d1, 0x516b, 0x5148, 0x751f)}.jp/`, // Japanese: Han + Latin is allowed
    'https://xn--mgbh0fb.xn--wgbh1c/', // مثال.مصر (Arabic only)
    'https://xn--e1afmkfd.test/', // пример: Cyrillic, but not a look-alike of a Latin word
  ];
  test('negative: legitimate international names', () => {
    expectNoFinding('mixed-script', legitimate);
    expectNoFinding('confusable-label', legitimate);
  });
});

describe('trusted-domain', () => {
  test('protected domains and their subdomains lower the score', () => {
    const f = expectFinding('trusted-domain', ['https://google.com/', 'https://mail.google.com/', 'https://www.github.com/']);
    assert.ok(f.weight < 0);
  });
  test('negative: look-alikes and suffix tricks are not trusted', () => {
    expectNoFinding('trusted-domain', ['https://google.com.evil.example/', 'https://notgoogle.com/', 'https://google.co/']);
  });
  test('options.protectedDomains replaces the default list', () => {
    expectFinding('trusted-domain', ['https://www.ecu.edu.eg/'], { protectedDomains: ['ecu.edu.eg'] });
    expectNoFinding('trusted-domain', ['https://google.com/'], { protectedDomains: ['ecu.edu.eg'] });
  });
});

describe('lookalike-domain', () => {
  test('flags typo-squats and homoglyphs of protected domains', () => {
    const suspicious = ['paypa1.com', 'rnicrosoft.com', 'g00gle.com', 'goolge.com', 'faceboook.com', 'arnazon.com', 'vvhatsapp.com', 'lnstagram.com', 'https://xn--pypal-4ve.test/', 'paypa1.test'];
    expectFinding('lookalike-domain', suspicious);
  });

  test('names which protected domain is imitated', () => {
    assert.equal(findingOf('paypa1.com', 'lookalike-domain')?.title, 'Looks like paypal.com');
    assert.equal(findingOf('rnicrosoft.com', 'lookalike-domain')?.title, 'Looks like microsoft.com');
    assert.equal(findingOf('g00gle.com', 'lookalike-domain')?.title, 'Looks like google.com');
  });

  test('plain typos are reported with their edit distance', () => {
    const f = findingOf('faceboook.com', 'lookalike-domain');
    assert.equal(f?.title, 'Very close to facebook.com');
    assert.match(f?.explanation ?? '', /1 edit/);
  });

  test('negative: the real domains and unrelated names', () => {
    expectNoFinding('lookalike-domain', ['google.com', 'mail.google.com', 'example.org', 'gitlab.com', 'amazonaws.com', 'githubusercontent.com', 'pineapple.example']);
  });

  test('options.maxEditDistance = 0 disables typo matching but keeps homoglyph matching', () => {
    expectNoFinding('lookalike-domain', ['goolge.com'], { maxEditDistance: 0 });
    expectFinding('lookalike-domain', ['g00gle.com'], { maxEditDistance: 0 });
  });

  test('custom protected domains are compared too', () => {
    const bank = { protectedDomains: ['mybank.example'] };
    assert.equal(findingOf('https://rnybank.test/', 'lookalike-domain', bank)?.title, 'Looks like mybank.example');
    assert.equal(findingOf('https://mybamk.test/', 'lookalike-domain', bank)?.title, 'Very close to mybank.example');
  });

  test('short protected names (4 letters or fewer) only match homoglyphs, not typos', () => {
    const ecu = { protectedDomains: ['ecu.edu.eg'] };
    // "есu" with Cyrillic е and с
    assert.equal(findingOf(`https://${cp(0x435, 0x441)}u.edu.eg/`, 'lookalike-domain', ecu)?.title, 'Looks like ecu.edu.eg');
    assert.equal(findingOf('https://ecv.edu.eg/', 'lookalike-domain', ecu), undefined);
  });
});

describe('brand placement', () => {
  test('brand-in-subdomain', () => {
    const f = expectFinding('brand-in-subdomain', ['http://paypal.com.account-verify.example/', `https://p${cp(0x430)}ypal.secure.example/`]);
    assert.match(f.explanation, /account-verify\.example/);
  });
  test('negative: the brand on its own domain, or as part of a longer word', () => {
    expectNoFinding('brand-in-subdomain', ['https://www.paypal.com/', 'https://pineapple.shop.example/', 'https://applesauce.recipes.example/']);
  });

  test('brand-in-domain (combosquatting)', () => expectFinding('brand-in-domain', ['https://paypal-secure-login.example/', 'https://login-microsoft.test/']));
  test('negative: a single word that merely contains a brand', () => expectNoFinding('brand-in-domain', ['https://pineapple.example/', 'https://login.microsoftonline.com/']));

  test('brand-other-suffix: low on its own, medium on free hosting', () => {
    assert.equal(expectFinding('brand-other-suffix', ['https://paypal.test/']).weight, WEIGHTS.brandOtherSuffix);
    assert.equal(expectFinding('brand-other-suffix', ['https://paypal.github.io/']).weight, WEIGHTS.brandOnHosting);
  });
  test('negative: the official domain', () => expectNoFinding('brand-other-suffix', ['https://paypal.com/']));

  test('brand-in-path (also on IP hosts)', () => expectFinding('brand-in-path', ['https://example.org/paypal/login', 'https://example.org/?next=apple-id', 'http://192.0.2.10/paypal/login']));
  test('negative: trusted domains and unrelated paths', () => expectNoFinding('brand-in-path', ['https://github.com/paypal', 'https://example.org/about']));
});

describe('subdomain structure', () => {
  test('deep-subdomains: low at 3 levels, medium at 5', () => {
    assert.equal(expectFinding('deep-subdomains', ['https://a.b.c.example.com/']).severity, 'low');
    assert.equal(expectFinding('deep-subdomains', ['https://a.b.c.d.e.example.com/']).severity, 'medium');
  });
  test('negative: www', () => expectNoFinding('deep-subdomains', ['https://www.example.com/', 'https://mail.google.com/']));

  test('tld-in-subdomain', () => expectFinding('tld-in-subdomain', ['https://secure.com.verify.example/', 'https://login.net-account.example.com.evil.test/']));
  test('negative: no fake ending', () => expectNoFinding('tld-in-subdomain', ['https://www.example.com/', 'https://community.example.org/']));
});

describe('length and shape', () => {
  test('long-url', () => expectFinding('long-url', [`https://example.com/${'a'.repeat(250)}`]));
  test('negative: short URL', () => expectNoFinding('long-url', ['https://example.com/a']));

  test('long-hostname', () => expectFinding('long-hostname', [`https://${'abcdefghij.'.repeat(5)}example/`]));
  test('negative: normal hostname', () => expectNoFinding('long-hostname', ['https://www.example.com/']));

  test('many-hyphens', () => expectFinding('many-hyphens', ['https://secure-login-update.example/']));
  test('negative: one hyphen, and punycode "xn--" does not count', () => expectNoFinding('many-hyphens', ['https://my-site.example/', 'https://xn--mnchen-3ya.example/']));

  test('many-digits', () => expectFinding('many-digits', ['https://shop12345.example/']));
  test('negative: a few digits', () => expectNoFinding('many-digits', ['https://web3.example/', 'https://365.example/']));
});

describe('destination hiding and hosting', () => {
  test('shortener', () => {
    expectFinding('shortener', ['https://bit.ly/abc', 'https://t.co/xyz']);
    assert.equal(analyzeUrl('https://bit.ly/abc').verdict, 'medium');
  });
  test('negative: names that only contain a shortener name', () => expectNoFinding('shortener', ['https://bitly.example/', 'https://example.com/bit.ly']));
  test('options.shorteners replaces the list', () => expectFinding('shortener', ['https://go.example/x'], { shorteners: ['go.example'] }));

  test('free-hosting', () => expectFinding('free-hosting', ['https://alice.github.io/project/', 'https://my-app.vercel.app/']));
  test('negative: the platform itself', () => expectNoFinding('free-hosting', ['https://github.com/alice', 'https://vercel.com/']));
});

describe('abused-tld', () => {
  test('frequently abused endings', () => {
    expectFinding('abused-tld', ['https://example.xyz/', 'https://example.tk/']);
    assert.match(expectFinding('abused-tld', ['https://invoice.zip/']).explanation, /file name/);
  });
  test('the wording says "frequently abused", not "malicious"', () => {
    const f = expectFinding('abused-tld', ['https://example.top/']);
    assert.match(f.title, /frequently abused/);
    assert.doesNotMatch(f.explanation, /malicious/i);
  });
  test('negative: common endings', () => expectNoFinding('abused-tld', ['https://example.com/', 'https://example.org/', 'http://192.168.1.1/']));
  test('options.abusedTlds replaces the list', () => {
    expectFinding('abused-tld', ['https://example.com/'], { abusedTlds: ['com'] });
    expectNoFinding('abused-tld', ['https://example.xyz/'], { abusedTlds: ['com'] });
  });
});

describe('port, encoding and downloads', () => {
  test('non-standard-port', () => expectFinding('non-standard-port', ['https://example.com:8443/', 'http://example.com:8080/']));
  test('negative: default ports (the URL parser drops them)', () => expectNoFinding('non-standard-port', ['https://example.com:443/', 'http://example.com:80/']));

  test('double-encoding', () => expectFinding('double-encoding', ['https://example.com/%252e%252e/admin']));
  test('negative: single encoding', () => expectNoFinding('double-encoding', ['https://example.com/a%20b']));

  test('heavy-encoding', () => expectFinding('heavy-encoding', [`https://example.com/${'%41'.repeat(12)}`]));
  test('negative: light encoding', () => expectNoFinding('heavy-encoding', ['https://example.com/a%20b%20c']));

  test('risky-extension: medium for a plain download', () => {
    for (const url of ['https://example.com/setup.exe', 'https://example.com/app.apk', 'https://example.com/run.js', 'https://example.com/x.msi', 'https://example.com/a.bat', 'https://example.com/s.scr']) {
      assert.equal(findingOf(url, 'risky-extension')?.severity, 'medium', url);
    }
  });
  test('risky-extension: high when disguised as a document', () => {
    const f = expectFinding('risky-extension', ['http://files.example/invoice.pdf.exe']);
    assert.equal(f.severity, 'high');
    assert.match(f.title, /\.pdf\.exe/);
  });
  test('negative: documents and extension-less paths', () => expectNoFinding('risky-extension', ['https://example.com/report.pdf', 'https://example.com/exe', 'https://example.com/']));
});

describe('sensitive-keywords', () => {
  test('weak on its own', () => {
    const f = expectFinding('sensitive-keywords', ['https://example.com/login']);
    assert.equal(f.weight, WEIGHTS.keywordsAlone);
    assert.equal(analyzeUrl('https://example.com/login').verdict, 'low');
  });
  test('stronger when combined with other signals', () => {
    assert.equal(expectFinding('sensitive-keywords', ['http://example.com/login']).weight, WEIGHTS.keywordsCombined);
  });
  test('lists the words it found', () => {
    assert.match(expectFinding('sensitive-keywords', ['https://secure-bank.example/account/verify']).title, /verify, account, secure, bank/);
  });
  test('negative: ordinary paths', () => expectNoFinding('sensitive-keywords', ['https://example.com/about', 'https://example.com/blog/post-1']));
});

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, domainParts, registeredDomainOf } from '../src/phishguard.js';

describe('registeredDomainOf', () => {
  const cases = [
    ['example.com', 'example.com'],
    ['www.example.com', 'example.com'],
    ['mail.google.com', 'google.com'],
    ['a.b.c.example.org', 'example.org'],
    // multi-part public suffixes
    ['www.bbc.co.uk', 'bbc.co.uk'],
    ['www.gov.uk', 'www.gov.uk'],
    ['ecu.edu.eg', 'ecu.edu.eg'],
    ['www.ecu.edu.eg', 'ecu.edu.eg'],
    ['portal.example.gov.eg', 'example.gov.eg'],
    ['shop.example.com.eg', 'example.com.eg'],
    ['shop.example.com.au', 'example.com.au'],
    ['www.example.co.jp', 'example.co.jp'],
    ['loja.example.com.br', 'example.com.br'],
    // private (hosting) suffixes: every user gets their own registered domain
    ['alice.github.io', 'alice.github.io'],
    ['docs.alice.github.io', 'alice.github.io'],
    ['my-app.vercel.app', 'my-app.vercel.app'],
    // normalisation
    ['WWW.Example.COM', 'example.com'],
    ['example.com.', 'example.com'],
  ];
  for (const [host, expected] of cases) {
    test(`${host} → ${expected}`, () => assert.equal(registeredDomainOf(host), expected));
  }

  const nulls = ['co.uk', 'github.io', 'com', 'localhost', '192.168.1.1', '[::1]', '', 'a..example.com'];
  for (const host of nulls) {
    test(`${JSON.stringify(host)} has no registered domain`, () => assert.equal(registeredDomainOf(host), null));
  }

  test('accepts a custom suffix list', () => {
    assert.equal(registeredDomainOf('shop.example.com.ng'), 'com.ng'); // unknown suffix: last label only
    assert.equal(registeredDomainOf('shop.example.com.ng', ['com.ng']), 'example.com.ng');
  });
});

describe('domainParts', () => {
  test('splits subdomains, registered label and public suffix', () => {
    assert.deepEqual(domainParts('login.secure.example.co.uk'), {
      publicSuffix: 'co.uk',
      registeredDomain: 'example.co.uk',
      registeredLabel: 'example',
      subdomainLabels: ['login', 'secure'],
    });
  });

  test('the "paypal.com.account-verify.example" trick', () => {
    const parts = domainParts('paypal.com.account-verify.example');
    assert.equal(parts?.registeredDomain, 'account-verify.example');
    assert.deepEqual(parts?.subdomainLabels, ['paypal', 'com']);
  });
});

describe('analyzeUrl registered-domain extraction', () => {
  test('uses the multi-part suffix list', () => {
    assert.equal(analyzeUrl('https://www.bbc.co.uk/news').registeredDomain, 'bbc.co.uk');
  });

  test('options.extraSuffixes extends the built-in list', () => {
    assert.equal(analyzeUrl('https://shop.example.com.ng/').registeredDomain, 'com.ng');
    assert.equal(analyzeUrl('https://shop.example.com.ng/', { extraSuffixes: ['com.ng'] }).registeredDomain, 'example.com.ng');
  });

  test('IP hosts have no registered domain', () => {
    assert.equal(analyzeUrl('http://192.168.1.1/').registeredDomain, null);
  });
});

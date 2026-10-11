import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, parseIPv4 } from '../src/phishguard.js';

const ids = (input) => analyzeUrl(input).findings.map((f) => f.id);

describe('parseIPv4: every form a browser accepts', () => {
  const encoded = [
    ['3232235777', '192.168.1.1', 'one decimal number'],
    ['0xC0A80101', '192.168.1.1', 'one hex number'],
    ['0xc0.0xa8.0x01.0x01', '192.168.1.1', 'hex parts'],
    ['0300.0250.0001.0001', '192.168.1.1', 'octal parts'],
    ['192.168.010.1', '192.168.8.1', 'a leading zero means octal: 010 = 8'],
    ['192.168.257', '192.168.1.1', 'three parts: the last one fills two bytes'],
    ['192.11010305', '192.168.1.1', 'two parts: the last one fills three bytes'],
    ['127.1', '127.0.0.1', 'the classic loopback shorthand'],
    ['4294967295', '255.255.255.255', 'largest address (no 32-bit signed overflow)'],
  ];
  for (const [host, address, why] of encoded) {
    test(`${host} → ${address} (${why})`, () => assert.deepEqual(parseIPv4(host), { address, canonical: false }));
  }

  test('dotted decimal is canonical', () => {
    assert.deepEqual(parseIPv4('192.168.1.1'), { address: '192.168.1.1', canonical: true });
    assert.deepEqual(parseIPv4('192.168.1.1.'), { address: '192.168.1.1', canonical: true });
  });

  for (const host of ['256.1.1.1', '1.2.3.4.5', 'example.com', '08.1.1.1', '4294967296', '', '1..1', '0xg1']) {
    test(`${JSON.stringify(host)} is not an IPv4 address`, () => assert.equal(parseIPv4(host), null));
  }
});

describe('IP host checks in analyzeUrl', () => {
  for (const url of ['http://3232235777/', 'http://0xC0A80101/', 'http://0300.0250.1.1/', 'http://192.168.010.1/', 'http://127.1/']) {
    test(`${url} is flagged as an encoded IP`, () => {
      const result = analyzeUrl(url);
      assert.ok(ids(url).includes('ip-host'));
      assert.ok(ids(url).includes('encoded-ip'));
      assert.equal(result.verdict, 'high');
    });
  }

  test('the explanation reveals the real address', () => {
    const encodedIp = analyzeUrl('http://3232235777/').findings.find((f) => f.id === 'encoded-ip');
    assert.match(encodedIp?.explanation ?? '', /192\.168\.1\.1/);
    assert.match(encodedIp?.explanation ?? '', /single decimal number/);
  });

  test('plain dotted IPv4 is an IP host but not "encoded"', () => {
    assert.ok(ids('http://192.168.1.1/').includes('ip-host'));
    assert.ok(!ids('http://192.168.1.1/').includes('encoded-ip'));
  });

  test('IPv6 literal', () => {
    assert.ok(ids('http://[2001:db8::1]/').includes('ip-host'));
    assert.ok(!ids('http://[2001:db8::1]/').includes('encoded-ip'));
  });

  test('negative: domain names are not IP hosts', () => {
    assert.ok(!ids('https://example.com/').includes('ip-host'));
    assert.ok(!ids('https://192-168-1-1.example/').includes('ip-host'));
  });
});

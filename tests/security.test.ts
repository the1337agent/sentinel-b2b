import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import { normalizeDomain, isPrivateIp, validateEmail, validateWebhookUrl, RateLimiter } from '../src/security.ts';

describe('normalizeDomain', () => {
  it('accepts and normalizes public domains', () => {
    assert.strictEqual(normalizeDomain('Example.COM'), 'example.com');
    assert.strictEqual(normalizeDomain('https://www.example.com/path?q=1'), 'www.example.com');
    assert.strictEqual(normalizeDomain('example.com.'), 'example.com');
  });
  it('rejects SSRF / internal targets', () => {
    for (const bad of [
      'localhost', 'foo.localhost', '127.0.0.1', '10.0.0.5', '192.168.1.1', '172.16.0.1',
      '169.254.169.254', '::1', '[::1]', '2130706433', '0x7f000001', '0177.0.0.1',
      'metadata.google.internal', 'printer.local', 'intranet', 'example.com:8080',
      'user@example.com', 'exa mple.com', '-bad.com', 'bad_.com', 'example.test', '', 42, null,
    ]) {
      assert.throws(() => normalizeDomain(bad as any), /./, `should reject ${String(bad)}`);
    }
  });
});

describe('isPrivateIp', () => {
  it('flags private/reserved ranges', () => {
    for (const ip of ['127.0.0.1','10.1.2.3','172.31.255.255','192.168.0.1','169.254.169.254','100.64.0.1','0.0.0.0','198.18.0.1','224.0.0.1','::1','fe80::1','fd00::1','::ffff:127.0.0.1','2001:db8::1']) {
      assert.strictEqual(isPrivateIp(ip), true, ip);
    }
  });
  it('allows public addresses', () => {
    for (const ip of ['93.184.216.34','8.8.8.8','172.32.0.1','2606:2800:220:1:248:1893:25c8:1946']) {
      assert.strictEqual(isPrivateIp(ip), false, ip);
    }
  });
});

describe('validateEmail / validateWebhookUrl', () => {
  it('validates emails', () => {
    assert.strictEqual(validateEmail(' User@Example.com '), 'user@example.com');
    for (const bad of ['nope', 'a@127.0.0.1', 'a@localhost', 'a b@example.com', '']) assert.throws(() => validateEmail(bad));
  });
  it('requires https public webhook URLs', () => {
    assert.ok(validateWebhookUrl('https://hooks.example.com/x'));
    for (const bad of ['http://hooks.example.com/x', 'https://127.0.0.1/x', 'https://user:pass@hooks.example.com/', 'https://hooks.example.com:8443/', 'not a url']) {
      assert.throws(() => validateWebhookUrl(bad), /./, bad);
    }
  });
});

describe('RateLimiter', () => {
  it('blocks after limit within window and resets after', () => {
    const rl = new RateLimiter(2, 1000);
    assert.strictEqual(rl.check('a', 0), 0);
    assert.strictEqual(rl.check('a', 10), 0);
    assert.ok(rl.check('a', 20) > 0);
    assert.strictEqual(rl.check('b', 20), 0);
    assert.strictEqual(rl.check('a', 2000), 0);
  });
});

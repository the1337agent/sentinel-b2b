import { describe, it, before, after } from 'node:test';
import * as assert from 'node:assert';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer } from '../src/server.ts';

let base = '';
let server: ReturnType<typeof createServer>;
let leadsFile = '';
const savedEnv = { ...process.env };

async function start(opts: Parameters<typeof createServer>[0] = {}) {
  const s = createServer({ leadsFile, ...opts });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const addr = s.address() as any;
  return { s, url: `http://127.0.0.1:${addr.port}` };
}
const post = (url: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });

describe('server', () => {
  before(async () => {
    leadsFile = path.join(await fs.mkdtemp(path.join(os.tmpdir(), 'sentinel-')), 'leads.jsonl');
    delete process.env.STRIPE_SECRET_KEY; delete process.env.STRIPE_PRICE_STARTER; delete process.env.STRIPE_PRICE_GROWTH;
    delete process.env.STRIPE_WEBHOOK_SECRET; delete process.env.CHECK_API_KEY; delete process.env.ALLOWED_ORIGINS;
    process.env.NODE_ENV = 'test';
    ({ s: server, url: base } = await start());
  });
  after(async () => { server.close(); process.env = savedEnv; });

  it('serves landing with pricing, scan form, contact, no fake social proof', async () => {
    const res = await fetch(base + '/');
    const html = await res.text();
    assert.strictEqual(res.status, 200);
    assert.match(html, /\$49/); assert.match(html, /\$99/);
    assert.match(html, /50 domains/); assert.match(html, /250 domains/);
    assert.match(html, /tyler@aipicksup\.com/);
    assert.match(html, /early access/i);
    assert.doesNotMatch(html, /testimonial|trusted by|customers love/i);
    assert.match(res.headers.get('content-security-policy') || '', /nonce-/);
    assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
    assert.strictEqual(res.headers.get('x-frame-options'), 'DENY');
    assert.strictEqual(res.headers.get('access-control-allow-origin'), null);
  });

  it('health is minimal; robots/sitemap exist', async () => {
    const h = await (await fetch(base + '/health')).json() as any;
    assert.strictEqual(h.status, 'ok'); assert.strictEqual(h.port, undefined); assert.strictEqual(h.uptime, undefined);
    assert.match(await (await fetch(base + '/robots.txt')).text(), /Disallow: \/api\//);
    assert.match(await (await fetch(base + '/sitemap.xml')).text(), /<urlset/);
  });

  it('blocks SSRF scan targets without network probing', async () => {
    for (const domain of ['localhost', '127.0.0.1', '169.254.169.254', '10.0.0.1', 'metadata.google.internal', 'example.com:22']) {
      const res = await post(base + '/api/scan', { domain });
      assert.strictEqual(res.status, 400, domain);
      const body = await res.json() as any;
      assert.ok(body.error && !/at\s+\w+\s+\(/.test(body.error), 'no stack leakage');
    }
  });

  it('rejects bad JSON, wrong content-type, oversized payloads, unknown routes', async () => {
    assert.strictEqual((await post(base + '/api/scan', '{bad')).status, 400);
    const wrongType = await fetch(base + '/api/scan', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' });
    assert.strictEqual(wrongType.status, 415);
    assert.strictEqual((await post(base + '/api/leads', { email: 'a@example.com', pad: 'x'.repeat(20_000) })).status, 413);
    assert.strictEqual((await fetch(base + '/nope')).status, 404);
    assert.strictEqual((await fetch(base + '/api/scan')).status, 405);
  });

  it('captures leads append-only and validates email; honeypot dropped', async () => {
    const res = await post(base + '/api/leads', { email: 'Lead@Example.com', domain: 'example.com' });
    assert.strictEqual(res.status, 201);
    assert.strictEqual((await post(base + '/api/leads', { email: 'not-an-email' })).status, 400);
    const honey = await post(base + '/api/leads', { email: 'bot@example.com', website: 'http://spam' });
    assert.strictEqual(honey.status, 200);
    const lines = (await fs.readFile(leadsFile, 'utf8')).trim().split('\n');
    assert.strictEqual(lines.length, 1);
    assert.strictEqual(JSON.parse(lines[0]).email, 'lead@example.com');
  });

  it('checkout returns honest 503 waitlist when Stripe unconfigured; validates plan', async () => {
    const res = await post(base + '/api/checkout', { plan: 'starter' });
    assert.strictEqual(res.status, 503);
    const body = await res.json() as any;
    assert.strictEqual(body.waitlist, true); assert.strictEqual(body.url, undefined);
    assert.strictEqual((await post(base + '/api/checkout', { plan: 'enterprise' })).status, 400);
  });

  it('checkout creates a session only with test key + price (injected fetch, no network)', async () => {
    process.env.STRIPE_SECRET_KEY = 'sk_test_fake_for_unit_test';
    process.env.STRIPE_PRICE_STARTER = 'price_test_starter';
    let seenBody = '';
    const { s, url } = await start({ fetchFn: (async (_u: any, init: any) => {
      seenBody = String(init.body);
      return new Response(JSON.stringify({ id: 'cs_test_123', url: 'https://checkout.stripe.com/test' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }) as any });
    try {
      const res = await post(url + '/api/checkout', { plan: 'starter', email: 'buyer@example.com' });
      assert.strictEqual(res.status, 200);
      assert.strictEqual(((await res.json()) as any).url, 'https://checkout.stripe.com/test');
      assert.match(seenBody, /price_test_starter/); assert.match(seenBody, /mode=subscription/);
    } finally { s.close(); delete process.env.STRIPE_SECRET_KEY; delete process.env.STRIPE_PRICE_STARTER; }
  });

  it('refuses live Stripe keys without explicit ALLOW_LIVE_STRIPE', async () => {
    process.env.STRIPE_SECRET_KEY = 'sk_live_fake_for_unit_test';
    process.env.STRIPE_PRICE_GROWTH = 'price_test_growth';
    try {
      const res = await post(base + '/api/checkout', { plan: 'growth' });
      assert.strictEqual(res.status, 503);
    } finally { delete process.env.STRIPE_SECRET_KEY; delete process.env.STRIPE_PRICE_GROWTH; }
  });

  it('stripe webhook fails closed in production when secret unset; bad signature rejected', async () => {
    process.env.NODE_ENV = 'production';
    try {
      assert.strictEqual((await post(base + '/api/webhooks/stripe', { type: 'x' })).status, 503);
      assert.strictEqual((await post(base + '/api/check', { domain: 'example.com' })).status, 503);
    } finally { process.env.NODE_ENV = 'test'; }
    process.env.STRIPE_WEBHOOK_SECRET = 'whsec_unit_test';
    try {
      const res = await post(base + '/api/webhooks/stripe', { type: 'x' }, { 'stripe-signature': 't=1,v1=bad' });
      assert.strictEqual(res.status, 401);
    } finally { delete process.env.STRIPE_WEBHOOK_SECRET; }
  });

  it('/api/check requires API key when configured and rejects arbitrary ports/webhooks', async () => {
    process.env.CHECK_API_KEY = 'unit-test-key';
    try {
      assert.strictEqual((await post(base + '/api/check', { domain: 'example.com' })).status, 401);
      const badPort = await post(base + '/api/check', { domain: 'example.com', port: 22 }, { 'X-Api-Key': 'unit-test-key' });
      assert.strictEqual(badPort.status, 400);
    } finally { delete process.env.CHECK_API_KEY; }
  });

  it('rate limits per IP', async () => {
    const { s, url } = await start({ rateLimits: { leads: 2 } });
    try {
      assert.strictEqual((await post(url + '/api/leads', { email: 'a@example.com' })).status, 201);
      assert.strictEqual((await post(url + '/api/leads', { email: 'b@example.com' })).status, 201);
      const third = await post(url + '/api/leads', { email: 'c@example.com' });
      assert.strictEqual(third.status, 429);
      assert.ok(third.headers.get('retry-after'));
    } finally { s.close(); }
  });

  it('CORS only for allowlisted origins', async () => {
    process.env.ALLOWED_ORIGINS = 'https://partner.example.com';
    try {
      const ok = await fetch(base + '/health', { headers: { Origin: 'https://partner.example.com' } });
      assert.strictEqual(ok.headers.get('access-control-allow-origin'), 'https://partner.example.com');
      const no = await fetch(base + '/health', { headers: { Origin: 'https://evil.example.com' } });
      assert.strictEqual(no.headers.get('access-control-allow-origin'), null);
    } finally { delete process.env.ALLOWED_ORIGINS; }
  });
});

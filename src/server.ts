import * as http from 'node:http';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { generateAuditReport } from './scanner-cli.ts';
import { checkTarget } from './engine.ts';
import { verifyStripeSignature } from './billing/stripe.ts';
import { landingHtml } from './landing.ts';
import {
  ValidationError, RateLimiter, clientIp, normalizeDomain, validateEmail, validateWebhookUrl,
} from './security.ts';
import type { MonitoredTarget } from './types.ts';

export interface ServerOptions {
  leadsFile?: string;
  rateLimits?: { scan?: number; leads?: number; checkout?: number; api?: number };
  fetchFn?: typeof fetch;
}

const isProd = () => process.env.NODE_ENV === 'production';
const envInt = (name: string, fallback: number) => {
  const n = parseInt(process.env[name] || '', 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

function securityHeaders(res: http.ServerResponse, nonce?: string) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy', nonce
    ? `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
    : "default-src 'none'; frame-ancestors 'none'");
  if (isProd()) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}

function applyCors(req: http.IncomingMessage, res: http.ServerResponse): boolean {
  // Same-origin by default. Cross-origin only for explicitly allowlisted origins.
  const origin = req.headers.origin;
  const allowed = (process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  res.setHeader('Vary', 'Origin');
  if (origin && allowed.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Api-Key');
    res.setHeader('Access-Control-Max-Age', '600');
    return true;
  }
  return false;
}

function sendJson(req: http.IncomingMessage, res: http.ServerResponse, status: number, data: unknown) {
  securityHeaders(res);
  applyCors(req, res);
  const body = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store' });
  res.end(req.method === 'HEAD' ? undefined : body);
}
function sendText(req: http.IncomingMessage, res: http.ServerResponse, status: number, body: string, type: string, nonce?: string) {
  securityHeaders(res, nonce);
  applyCors(req, res);
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body) });
  res.end(req.method === 'HEAD' ? undefined : body);
}

class HttpError extends Error { status: number; constructor(status: number, message: string) { super(message); this.status = status; } }

function parseBody(req: http.IncomingMessage, maxBytes: number): Promise<{ raw: string; json: any }> {
  const type = (req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/json') return Promise.reject(new HttpError(415, 'Content-Type must be application/json'));
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    const timer = setTimeout(() => { req.destroy(); reject(new HttpError(408, 'Request timed out')); }, 10_000);
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 1_048_576) { clearTimeout(timer); req.destroy(); reject(new HttpError(413, 'Payload too large')); return; }
      if (size > maxBytes) { tooLarge = true; chunks.length = 0; return; } // drain + discard, respond 413 on end
      if (!tooLarge) chunks.push(chunk);
    });
    req.on('end', () => {
      clearTimeout(timer);
      if (tooLarge) return reject(new HttpError(413, 'Payload too large'));
      const raw = Buffer.concat(chunks).toString('utf8');
      try { resolve({ raw, json: raw ? JSON.parse(raw) : {} }); }
      catch { reject(new HttpError(400, 'Invalid JSON body')); }
    });
    req.on('error', () => { clearTimeout(timer); reject(new HttpError(400, 'Could not read request body')); });
  });
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a); const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function publicBaseUrl(req: http.IncomingMessage): string {
  const configured = process.env.PUBLIC_BASE_URL?.replace(/\/$/, '');
  if (configured) return configured;
  const host = String(req.headers.host || 'localhost:3000');
  if (!/^[a-z0-9.-]+(:\d+)?$/i.test(host)) return 'http://localhost:3000';
  const proto = isProd() ? 'https' : 'http';
  return `${proto}://${host}`;
}

export function createServer(options: ServerOptions = {}): http.Server {
  const limiters = {
    scan: new RateLimiter(options.rateLimits?.scan ?? envInt('RATE_LIMIT_SCAN_PER_MIN', 10)),
    leads: new RateLimiter(options.rateLimits?.leads ?? envInt('RATE_LIMIT_LEADS_PER_MIN', 5)),
    checkout: new RateLimiter(options.rateLimits?.checkout ?? envInt('RATE_LIMIT_CHECKOUT_PER_MIN', 10)),
    api: new RateLimiter(options.rateLimits?.api ?? envInt('RATE_LIMIT_API_PER_MIN', 60)),
  };
  const fetchFn = options.fetchFn ?? fetch;

  const rateLimited = (req: http.IncomingMessage, res: http.ServerResponse, bucket: keyof typeof limiters): boolean => {
    const wait = limiters[bucket].check(`${bucket}:${clientIp(req as any)}`);
    if (wait > 0) {
      res.setHeader('Retry-After', String(wait));
      sendJson(req, res, 429, { error: 'Too many requests. Please try again shortly.' });
      return true;
    }
    return false;
  };

  const server = http.createServer(async (req, res) => {
    const requestId = crypto.randomUUID();
    res.setHeader('X-Request-Id', requestId);
    try {
      const url = new URL(req.url || '/', 'http://internal');
      const route = url.pathname;

      if (req.method === 'OPTIONS') {
        securityHeaders(res);
        const corsOk = applyCors(req, res);
        res.writeHead(corsOk ? 204 : 403);
        return res.end();
      }

      if ((req.method === 'GET' || req.method === 'HEAD') && route === '/') {
        const nonce = crypto.randomBytes(16).toString('base64');
        return sendText(req, res, 200, landingHtml(nonce), 'text/html; charset=utf-8', nonce);
      }
      if ((req.method === 'GET' || req.method === 'HEAD') && route === '/health') {
        return sendJson(req, res, 200, { status: 'ok', service: 'sentinel-b2b', timestamp: new Date().toISOString() });
      }
      if ((req.method === 'GET' || req.method === 'HEAD') && route === '/robots.txt') {
        return sendText(req, res, 200, `User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: ${publicBaseUrl(req)}/sitemap.xml\n`, 'text/plain; charset=utf-8');
      }
      if ((req.method === 'GET' || req.method === 'HEAD') && route === '/sitemap.xml') {
        const base = publicBaseUrl(req).replace(/&/g, '&amp;').replace(/</g, '&lt;');
        return sendText(req, res, 200, `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${base}/</loc></url></urlset>\n`, 'application/xml; charset=utf-8');
      }

      if (req.method === 'POST' && route === '/api/scan') {
        if (rateLimited(req, res, 'scan')) return;
        const { json } = await parseBody(req, 16_384);
        const domain = normalizeDomain(json?.domain); // strict validation before any network I/O
        const report = await Promise.race([
          generateAuditReport(domain),
          new Promise<never>((_, reject) => setTimeout(() => reject(new HttpError(504, 'Scan timed out. Please try again.')), 20_000)),
        ]);
        return sendJson(req, res, 200, report);
      }

      if (req.method === 'POST' && route === '/api/leads') {
        if (rateLimited(req, res, 'leads')) return;
        const { json } = await parseBody(req, 16_384);
        if (json?.website) return sendJson(req, res, 200, { ok: true }); // honeypot: silently drop bots
        const email = validateEmail(json?.email);
        const domain = json?.domain ? normalizeDomain(json.domain) : undefined;
        const lead = { email, domain, source: typeof json?.source === 'string' ? json.source.slice(0, 64) : 'landing', capturedAt: new Date().toISOString() };
        const leadsFile = options.leadsFile || process.env.LEADS_FILE || path.join(process.cwd(), 'data', 'leads.jsonl');
        await fs.mkdir(path.dirname(leadsFile), { recursive: true });
        await fs.appendFile(leadsFile, JSON.stringify(lead) + '\n', { encoding: 'utf8', mode: 0o600 });
        const webhook = process.env.LEAD_WEBHOOK_URL;
        if (webhook) {
          try {
            const safe = validateWebhookUrl(webhook);
            await fetchFn(safe, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ event: 'sentinel.lead', data: lead }), signal: AbortSignal.timeout(3000), redirect: 'error' });
          } catch { console.error(`[${requestId}] Lead webhook delivery failed (lead still stored)`); }
        }
        return sendJson(req, res, 201, { ok: true, message: 'You are on the early-access list.' });
      }

      if (req.method === 'POST' && route === '/api/checkout') {
        if (rateLimited(req, res, 'checkout')) return;
        const { json } = await parseBody(req, 16_384);
        const plan = json?.plan;
        if (plan !== 'starter' && plan !== 'growth') throw new ValidationError("plan must be 'starter' or 'growth'");
        const email = json?.email ? validateEmail(json.email) : undefined;
        const secretKey = process.env.STRIPE_SECRET_KEY || '';
        const priceId = plan === 'starter' ? process.env.STRIPE_PRICE_STARTER : process.env.STRIPE_PRICE_GROWTH;
        if (!secretKey || !priceId) {
          return sendJson(req, res, 503, { error: 'Checkout is not open yet. Join the early-access list below, or email tyler@aipicksup.com.', waitlist: true });
        }
        if (!secretKey.startsWith('sk_test_') && process.env.ALLOW_LIVE_STRIPE !== 'true') {
          console.error(`[${requestId}] Refusing non-test Stripe key without ALLOW_LIVE_STRIPE=true`);
          return sendJson(req, res, 503, { error: 'Checkout is not open yet. Join the early-access list below, or email tyler@aipicksup.com.', waitlist: true });
        }
        const base = publicBaseUrl(req);
        const form = new URLSearchParams({
          mode: 'subscription',
          'line_items[0][price]': priceId,
          'line_items[0][quantity]': '1',
          success_url: `${base}/?checkout=success`,
          cancel_url: `${base}/?checkout=cancelled`,
          'metadata[plan]': plan,
        });
        if (email) form.set('customer_email', email);
        let stripeRes: Response;
        try {
          stripeRes = await fetchFn('https://api.stripe.com/v1/checkout/sessions', {
            method: 'POST',
            headers: { Authorization: `Bearer ${secretKey}`, 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form.toString(),
            signal: AbortSignal.timeout(10_000),
          });
        } catch {
          return sendJson(req, res, 502, { error: 'Could not reach the payment provider. Please try again.' });
        }
        const data: any = await stripeRes.json().catch(() => ({}));
        if (!stripeRes.ok || typeof data?.url !== 'string') {
          console.error(`[${requestId}] Stripe checkout failed with status ${stripeRes.status}`);
          return sendJson(req, res, 502, { error: 'Could not create a checkout session. Please try again.' });
        }
        return sendJson(req, res, 200, { url: data.url, sessionId: data.id });
      }

      if (req.method === 'POST' && route === '/api/check') {
        if (rateLimited(req, res, 'api')) return;
        const apiKey = process.env.CHECK_API_KEY || process.env.API_KEY || '';
        if (!apiKey) {
          if (isProd()) return sendJson(req, res, 503, { error: 'Check API is not configured.' });
        } else {
          const presented = String(req.headers['x-api-key'] || '').trim() ||
            String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
          if (!presented || !timingSafeEqualStr(presented, apiKey)) {
            return sendJson(req, res, 401, { error: 'Unauthorized' });
          }
        }
        const { json } = await parseBody(req, 16_384);
        const target: MonitoredTarget = {
          id: typeof json?.id === 'string' ? json.id.slice(0, 128) : 'adhoc',
          organizationId: typeof json?.organizationId === 'string' ? json.organizationId.slice(0, 128) : 'adhoc',
          domain: normalizeDomain(json?.domain),
          port: json?.port,
          alertThresholdDays: Array.isArray(json?.alertThresholdDays) ? json.alertThresholdDays.filter((n: unknown) => Number.isFinite(n)).slice(0, 10) : [30, 14, 7, 3],
          // webhookUrl/slackWebhookUrl/alertEmail intentionally NOT accepted from callers (SSRF/spam);
          // alert targets belong in server-side configuration, not request bodies.
        };
        if (target.port !== undefined && ![443, 8443].includes(target.port)) throw new ValidationError('Only ports 443 and 8443 can be checked');
        const result = await checkTarget(target);
        return sendJson(req, res, 200, result);
      }

      if (req.method === 'POST' && route === '/api/webhooks/stripe') {
        const { raw, json } = await parseBody(req, 262_144);
        const secret = process.env.STRIPE_WEBHOOK_SECRET || '';
        if (!secret) {
          if (isProd()) {
            console.error(`[${requestId}] Stripe webhook rejected: secret not configured in production`);
            return sendJson(req, res, 503, { error: 'Webhook not configured' });
          }
          console.warn(`[${requestId}] Stripe webhook accepted WITHOUT signature verification (non-production only)`);
        } else {
          const sig = String(req.headers['stripe-signature'] || '');
          if (!verifyStripeSignature(raw, sig, secret)) {
            return sendJson(req, res, 401, { error: 'Invalid Stripe signature' });
          }
        }
        const type = typeof json?.type === 'string' ? json.type.slice(0, 128) : 'unknown';
        console.log(`[${requestId}] Stripe webhook received: ${type}`);
        // NOTE: no provisioning/persistence yet — acknowledge only. See README gaps.
        return sendJson(req, res, 200, { received: true });
      }

      if (route.startsWith('/api/') || route === '/health') {
        return sendJson(req, res, 405, { error: 'Method not allowed' });
      }
      return sendJson(req, res, 404, { error: 'Not found' });
    } catch (err) {
      if (err instanceof ValidationError) return sendJson(req, res, 400, { error: err.message });
      if (err instanceof HttpError) return sendJson(req, res, err.status, { error: err.message });
      console.error(`[${requestId}] Unhandled error:`, err instanceof Error ? err.message : 'unknown');
      if (!res.headersSent) return sendJson(req, res, 500, { error: 'Internal server error' });
      res.end();
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxRequestsPerSocket = 100;
  return server;
}

export const server = createServer();

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = envInt('PORT', 3000);
  server.listen(port, () => console.log(`[Sentinel B2B] Listening on port ${port} (NODE_ENV=${process.env.NODE_ENV || 'development'})`));
  const shutdown = () => server.close(() => process.exit(0));
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

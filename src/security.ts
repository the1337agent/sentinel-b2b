import * as dns from 'node:dns/promises';
import * as net from 'node:net';

export class ValidationError extends Error {
  status = 400;
  constructor(message: string) { super(message); this.name = 'ValidationError'; }
}

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.intranet', '.lan', '.home', '.corp', '.onion', '.test', '.example', '.invalid'];
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** Normalize + strictly validate a public domain name. Rejects IPs, localhost, internal suffixes, credentials, ports. */
export function normalizeDomain(input: unknown): string {
  if (typeof input !== 'string') throw new ValidationError('domain must be a string');
  let d = input.trim().toLowerCase();
  if (!d || d.length > 253) throw new ValidationError('Invalid domain');
  d = d.replace(/^https?:\/\//, '');
  // Reject anything with credentials, port, path-only tricks, whitespace, wildcards, underscores
  if (/[\s@_*\\]/.test(d)) throw new ValidationError('Invalid domain');
  d = d.split('/')[0].split('?')[0].split('#')[0];
  if (d.includes(':')) throw new ValidationError('Ports are not allowed; provide a bare domain');
  if (d.endsWith('.')) d = d.slice(0, -1);
  if (!d || d.length > 253) throw new ValidationError('Invalid domain');
  if (net.isIP(d)) throw new ValidationError('IP addresses are not allowed; provide a public domain name');
  // Encoded-IP forms: single numeric label, hex, 0x.., dotted numerics
  if (/^[0-9]+$/.test(d) || /^0x[0-9a-f]+$/.test(d) || /^[0-9.]+$/.test(d)) {
    throw new ValidationError('IP addresses are not allowed; provide a public domain name');
  }
  if (d === 'localhost' || BLOCKED_SUFFIXES.some((s) => d.endsWith(s))) {
    throw new ValidationError('Internal or reserved domains are not allowed');
  }
  const labels = d.split('.');
  if (labels.length < 2) throw new ValidationError('Provide a fully qualified public domain (e.g. example.com)');
  for (const label of labels) {
    if (!LABEL.test(label)) throw new ValidationError('Invalid domain');
  }
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld) && !tld.startsWith('xn--')) throw new ValidationError('Invalid domain');
  return d;
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, p) => ((acc << 8) + Number(p)) >>> 0, 0);
}
function inV4(ip: string, base: string, bits: number): boolean {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}

const PRIVATE_V4: Array<[string, number]> = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

export function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) return PRIVATE_V4.some(([b, bits]) => inV4(ip, b, bits));
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    // IPv4-mapped / compatible
    const mapped = lower.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/) || lower.match(/^::(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]);
    const first = parseInt(lower.split(':')[0] || '0', 16);
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
    if ((first & 0xff00) === 0xff00) return true; // multicast
    if (lower.startsWith('2001:db8:') || lower === '2001:db8::') return true; // documentation
    if (lower.startsWith('64:ff9b:')) return true; // NAT64 well-known prefix embeds v4
    return false;
  }
  return true; // unparseable => treat as unsafe
}

/**
 * Resolve a domain and require every returned address to be public.
 * Returns validated addresses so callers can pin the connection to one (anti DNS-rebinding).
 * Dev-only escape hatch: SENTINEL_ALLOW_FAKE_IP_DNS=true tolerates 198.18.0.0/15 fake-IP
 * resolvers (some local proxies); it is ignored when NODE_ENV=production.
 */
export async function resolvePublicAddresses(domain: string): Promise<Array<{ address: string; family: number }>> {
  let addrs: Array<{ address: string; family: number }>;
  try {
    addrs = await dns.lookup(domain, { all: true, verbatim: true });
  } catch {
    throw new ValidationError('Domain does not resolve');
  }
  if (!addrs.length) throw new ValidationError('Domain does not resolve');
  const allowFakeIp = process.env.NODE_ENV !== 'production' && process.env.SENTINEL_ALLOW_FAKE_IP_DNS === 'true';
  for (const { address } of addrs) {
    if (isPrivateIp(address)) {
      if (allowFakeIp && net.isIPv4(address) && inV4(address, '198.18.0.0', 15)) continue;
      throw new ValidationError('Domain resolves to a non-public address and cannot be scanned');
    }
  }
  return addrs;
}

export async function assertPublicDomain(input: unknown): Promise<string> {
  const domain = normalizeDomain(input);
  await resolvePublicAddresses(domain);
  return domain;
}

const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
export function validateEmail(input: unknown): string {
  if (typeof input !== 'string') throw new ValidationError('email must be a string');
  const email = input.trim().toLowerCase();
  if (email.length > 254 || !EMAIL_RE.test(email)) throw new ValidationError('Invalid email address');
  // Domain part must pass the same public-domain rules (no IP/localhost emails)
  normalizeDomain(email.split('@')[1]);
  return email;
}

/** Webhook targets: https only, public domain, no credentials. http://localhost allowed outside production for local testing. */
export function validateWebhookUrl(input: unknown): string {
  if (typeof input !== 'string' || input.length > 2048) throw new ValidationError('Invalid webhook URL');
  let url: URL;
  try { url = new URL(input); } catch { throw new ValidationError('Invalid webhook URL'); }
  if (url.username || url.password) throw new ValidationError('Webhook URL must not contain credentials');
  const isLocalDev = process.env.NODE_ENV !== 'production' && url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  if (url.protocol !== 'https:' && !isLocalDev) throw new ValidationError('Webhook URL must use https');
  if (!isLocalDev) normalizeDomain(url.hostname); // rejects IPs, localhost, internal suffixes
  if (url.port && url.port !== '443' && !isLocalDev) throw new ValidationError('Webhook URL port not allowed');
  return url.toString();
}

export class RateLimiter {
  private hits = new Map<string, { count: number; resetAt: number }>();
  private limit: number; private windowMs: number;
  constructor(limit: number, windowMs = 60_000) { this.limit = limit; this.windowMs = windowMs; }
  /** Returns 0 if allowed, else seconds to wait. */
  check(key: string, now = Date.now()): number {
    if (this.hits.size > 10_000) { // bound memory
      for (const [k, v] of this.hits) if (v.resetAt <= now) this.hits.delete(k);
    }
    const entry = this.hits.get(key);
    if (!entry || entry.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + this.windowMs });
      return 0;
    }
    entry.count += 1;
    if (entry.count > this.limit) return Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
    return 0;
  }
}

export function clientIp(req: { headers: Record<string, unknown>; socket?: { remoteAddress?: string } }): string {
  if (process.env.TRUST_PROXY === 'true') {
    const xff = req.headers['x-forwarded-for'];
    const first = (Array.isArray(xff) ? xff[0] : xff)?.toString().split(',')[0]?.trim();
    if (first && net.isIP(first)) return first;
  }
  return req.socket?.remoteAddress || 'unknown';
}

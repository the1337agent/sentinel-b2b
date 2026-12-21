import * as dns from 'node:dns/promises';
import type { DNSInfo } from '../types.ts';
import { normalizeDomain, isPrivateIp } from '../security.ts';

function withTimeout<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  return Promise.race([p, new Promise<T>((r) => setTimeout(() => r(fallback), ms))]);
}

export async function checkDNS(domain: string, timeoutMs = 5000): Promise<DNSInfo> {
  const cleanDomain = normalizeDomain(domain);
  const start = Date.now();
  const [a, cname, mx] = await Promise.all([
    withTimeout(dns.resolve4(cleanDomain).catch(() => [] as string[]), timeoutMs, []),
    withTimeout(dns.resolveCname(cleanDomain).catch(() => [] as string[]), timeoutMs, []),
    withTimeout(dns.resolveMx(cleanDomain).catch(() => [] as Array<{ exchange: string; priority: number }>), timeoutMs, []),
  ]);
  // Never echo non-public addresses back to callers.
  const aRecords = a.filter((ip) => !isPrivateIp(ip)).slice(0, 20);
  const cnameRecords = cname.map((c) => String(c).slice(0, 253)).slice(0, 20);
  const mxRecords = mx.map((m) => `${String(m.exchange).slice(0, 253)} (pri: ${m.priority})`).slice(0, 20);
  return {
    resolves: aRecords.length > 0 || cnameRecords.length > 0,
    aRecords, cnameRecords, mxRecords,
    responseTimeMs: Date.now() - start,
  };
}

import type { DomainExpiryInfo } from '../types.ts';
import { normalizeDomain } from '../security.ts';

export async function checkDomainExpiry(domain: string, options: { timeoutMs?: number } = {}): Promise<DomainExpiryInfo> {
  const cleanDomain = normalizeDomain(domain);
  const timeoutMs = Math.min(Math.max(options.timeoutMs ?? 6000, 500), 10_000);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(cleanDomain)}`, {
      headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'SentinelB2B-Monitor/1.0' },
      signal: controller.signal,
      redirect: 'follow',
    });
    if (!response.ok) return { domain: cleanDomain, rdapAvailable: false };
    const text = (await response.text()).slice(0, 262_144); // cap upstream body
    const data: any = JSON.parse(text);
    let expiresAt: string | undefined;
    if (Array.isArray(data.events)) {
      const ev = data.events.find((e: any) => e.eventAction === 'expiration' || e.eventAction === 'registration expiration');
      if (ev?.eventDate && !Number.isNaN(Date.parse(ev.eventDate))) expiresAt = new Date(ev.eventDate).toISOString();
    }
    let registrar: string | undefined;
    if (Array.isArray(data.entities)) {
      const reg = data.entities.find((e: any) => Array.isArray(e.roles) && e.roles.includes('registrar'));
      const fn = reg?.vcardArray?.[1]?.find((item: any) => item[0] === 'fn');
      if (typeof fn?.[3] === 'string') registrar = fn[3].slice(0, 200);
    }
    return {
      domain: cleanDomain,
      registrar,
      expiresAt,
      daysRemaining: expiresAt ? Math.floor((Date.parse(expiresAt) - Date.now()) / 86_400_000) : undefined,
      status: Array.isArray(data.status) ? data.status.filter((s: unknown) => typeof s === 'string').slice(0, 20) : [],
      rdapAvailable: true,
    };
  } catch {
    return { domain: cleanDomain, rdapAvailable: false };
  } finally {
    clearTimeout(timer);
  }
}

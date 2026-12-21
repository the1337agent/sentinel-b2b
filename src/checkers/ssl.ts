import * as tls from 'node:tls';
import type { SSLInfo } from '../types.ts';
import { normalizeDomain, resolvePublicAddresses, ValidationError } from '../security.ts';

export interface SSLCheckOptions { timeoutMs?: number; port?: number }

const ALLOWED_PORTS = new Set([443, 8443]);

export async function checkSSL(domain: string, options: SSLCheckOptions = {}): Promise<SSLInfo> {
  const cleanDomain = normalizeDomain(domain);
  const port = options.port ?? 443;
  if (!ALLOWED_PORTS.has(port)) throw new ValidationError('Only ports 443 and 8443 can be checked');
  const timeoutMs = Math.min(Math.max(options.timeoutMs ?? 6000, 500), 10_000);
  // Resolve + validate first, then pin the TLS connection to a validated public IP
  // (servername keeps SNI/cert identity) to defeat DNS-rebinding between check and connect.
  const addresses = await resolvePublicAddresses(cleanDomain);
  const target = addresses[0];

  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn: () => void) => { if (!settled) { settled = true; fn(); } };
    const socket = tls.connect(
      { host: target.address, port, servername: cleanDomain, rejectUnauthorized: false },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            return done(() => reject(new Error('No peer certificate returned')));
          }
          const validTo = new Date(cert.valid_to);
          const validFrom = new Date(cert.valid_from);
          const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / 86_400_000);
          const issuer = typeof cert.issuer === 'object' ? (cert.issuer.O || cert.issuer.CN || 'Unknown') : String(cert.issuer);
          const subject = typeof cert.subject === 'object' ? (cert.subject.CN || cleanDomain) : String(cert.subject);
          const info: SSLInfo = {
            valid: socket.authorized && daysRemaining > 0,
            issuer: String(issuer).slice(0, 200),
            subject: String(subject).slice(0, 200),
            validFrom: validFrom.toISOString(),
            validTo: validTo.toISOString(),
            daysRemaining,
            fingerprint: cert.fingerprint256,
            protocol: socket.getProtocol() || undefined,
          };
          socket.end();
          done(() => resolve(info));
        } catch (err) { socket.destroy(); done(() => reject(err)); }
      },
    );
    socket.setTimeout(timeoutMs, () => { socket.destroy(); done(() => reject(new Error('TLS connection timeout'))); });
    socket.on('error', (err) => { socket.destroy(); done(() => reject(err)); });
  });
}

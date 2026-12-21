import * as crypto from 'node:crypto';

export function verifyStripeSignature(
  rawBody: string,
  sigHeader: string,
  secret: string,
  toleranceSeconds: number = 300
): boolean {
  if (!sigHeader || !secret) return false;

  let timestamp: string | undefined;
  const signatures: string[] = [];
  for (const item of sigHeader.split(',')) {
    const eq = item.indexOf('=');
    if (eq < 1) continue;
    const key = item.slice(0, eq).trim();
    const val = item.slice(eq + 1).trim();
    if (key === 't') timestamp = val;
    if (key === 'v1' && val) signatures.push(val);
  }
  const expectedSig = signatures[0];

  if (!timestamp || !expectedSig) return false;

  const now = Math.floor(Date.now() / 1000);
  const ts = parseInt(timestamp, 10);
  if (isNaN(ts) || Math.abs(now - ts) > toleranceSeconds) {
    return false;
  }

  const payload = `${timestamp}.${rawBody}`;
  const computedSig = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('hex');

  const computed = Buffer.from(computedSig, 'utf8');
  return signatures.some((sig) => {
    const candidate = Buffer.from(sig, 'utf8');
    return candidate.length === computed.length && crypto.timingSafeEqual(computed, candidate);
  });
}

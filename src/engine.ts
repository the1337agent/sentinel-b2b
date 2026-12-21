import type { MonitoredTarget, TargetCheckResult, AlertMessage } from './types.ts';
import { checkSSL } from './checkers/ssl.ts';
import { checkDomainExpiry } from './checkers/domain.ts';
import { checkDNS } from './checkers/dns.ts';
import { dispatchAlert } from './alerts/dispatcher.ts';
import { normalizeDomain, ValidationError } from './security.ts';
import { pathToFileURL } from 'node:url';

export async function checkTarget(target: MonitoredTarget): Promise<TargetCheckResult> {
  let domain: string;
  try {
    domain = normalizeDomain(target?.domain);
    if (target.port !== undefined && ![443, 8443].includes(target.port)) throw new ValidationError('Only ports 443 and 8443 can be checked');
  } catch (err) {
    return { targetId: String(target?.id ?? ''), domain: String(target?.domain ?? ''), checkedAt: new Date().toISOString(), status: 'critical', issues: [err instanceof Error ? err.message : 'Invalid target'] };
  }
  target = { ...target, domain };
  const issues: string[] = [];
  let status: TargetCheckResult['status'] = 'healthy';

  const [sslRes, domainRes, dnsRes] = await Promise.allSettled([
    checkSSL(target.domain, { port: target.port || 443 }),
    checkDomainExpiry(target.domain),
    checkDNS(target.domain),
  ]);

  const ssl = sslRes.status === 'fulfilled' ? sslRes.value : undefined;
  const domainExpiry = domainRes.status === 'fulfilled' ? domainRes.value : undefined;
  const dns = dnsRes.status === 'fulfilled' ? dnsRes.value : undefined;

  // Evaluate DNS
  if (dns && !dns.resolves) {
    status = 'critical';
    issues.push(`DNS Resolution Failure: ${target.domain} does not resolve to any active IP or CNAME.`);
  }

  // Evaluate SSL
  if (!ssl) {
    status = 'critical';
    issues.push(`SSL Connection Failed: Unable to establish secure TLS handshake on port ${target.port || 443}.`);
  } else if (!ssl.valid) {
    status = 'critical';
    issues.push(`Invalid SSL Certificate: Certificate is expired, untrusted, or has hostname mismatch.`);
  } else {
    if (ssl.daysRemaining <= 3) {
      status = 'critical';
      issues.push(`CRITICAL: SSL certificate expires in ${ssl.daysRemaining} days (expires ${ssl.validTo}).`);
    } else if (ssl.daysRemaining <= 14) {
      if (status !== 'critical') status = 'warning';
      issues.push(`WARNING: SSL certificate expires in ${ssl.daysRemaining} days (expires ${ssl.validTo}).`);
    }
  }

  // Evaluate Domain Expiry
  if (domainExpiry && domainExpiry.daysRemaining !== undefined) {
    if (domainExpiry.daysRemaining <= 7) {
      status = 'critical';
      issues.push(`CRITICAL: Domain registration expires in ${domainExpiry.daysRemaining} days.`);
    } else if (domainExpiry.daysRemaining <= 30) {
      if (status !== 'critical') status = 'warning';
      issues.push(`WARNING: Domain registration expires in ${domainExpiry.daysRemaining} days.`);
    }
  }

  const result: TargetCheckResult = {
    targetId: target.id,
    domain: target.domain,
    checkedAt: new Date().toISOString(),
    status,
    ssl,
    domainExpiry,
    dns,
    issues,
  };

  // If status is degraded, dispatch alert
  if (status === 'warning' || status === 'critical') {
    const alert: AlertMessage = {
      severity: status,
      domain: target.domain,
      title: `${status.toUpperCase()} Alert: Action Required for ${target.domain}`,
      summary: issues.join('\n'),
      details: issues,
      timestamp: result.checkedAt,
      recommendedAction: status === 'critical'
        ? 'Immediate renewal or reconfiguration required within 24-72 hours to prevent downtime.'
        : 'Review certificate auto-renewal settings or domain registrar autorenew status.',
    };

    await dispatchAlert(target, alert);
  }

  return result;
}

export async function runMonitoringCycle(targets: MonitoredTarget[]): Promise<TargetCheckResult[]> {
  console.log(`[Sentinel Engine] Starting monitoring cycle for ${targets.length} targets...`);
  const results = await Promise.all(targets.map((t) => checkTarget(t)));
  const criticals = results.filter((r) => r.status === 'critical').length;
  const warnings = results.filter((r) => r.status === 'warning').length;
  const healthy = results.filter((r) => r.status === 'healthy').length;

  console.log(`[Sentinel Engine] Cycle complete: ${healthy} Healthy, ${warnings} Warning, ${criticals} Critical.`);
  return results;
}

// Sample execution when run directly
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const sampleTargets: MonitoredTarget[] = [
    {
      id: 'target-1',
      organizationId: 'org-demo',
      domain: 'google.com',
      alertThresholdDays: [30, 14, 7, 3],
    },
    {
      id: 'target-2',
      organizationId: 'org-demo',
      domain: 'github.com',
      alertThresholdDays: [30, 14, 7, 3],
    },
    {
      id: 'target-3',
      organizationId: 'org-demo',
      domain: 'expired.badssl.com',
      alertThresholdDays: [30, 14, 7, 3],
    },
  ];

  runMonitoringCycle(sampleTargets).then((results) => {
    console.log('\n--- Check Results Summary ---');
    for (const r of results) {
      console.log(`[${r.status.toUpperCase()}] ${r.domain} | Issues: ${r.issues.length ? r.issues.join('; ') : 'None'}`);
      if (r.ssl) {
        console.log(`  SSL: ${r.ssl.daysRemaining} days remaining (Issuer: ${r.ssl.issuer})`);
      }
      if (r.domainExpiry?.expiresAt) {
        console.log(`  Domain: ${r.domainExpiry.daysRemaining} days remaining (Registrar: ${r.domainExpiry.registrar || 'N/A'})`);
      }
    }
  });
}

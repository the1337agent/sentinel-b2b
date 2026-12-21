import { checkSSL } from './checkers/ssl.ts';
import { checkDomainExpiry } from './checkers/domain.ts';
import { checkDNS } from './checkers/dns.ts';
import { normalizeDomain, assertPublicDomain } from './security.ts';
import { pathToFileURL } from 'node:url';

interface ScanReport {
  domain: string;
  scannedAt: string;
  overallScore: number; // 0 - 100
  sslHealth: string;
  domainHealth: string;
  dnsHealth: string;
  findings: string[];
  recommendations: string[];
}

export async function generateAuditReport(domain: string): Promise<ScanReport> {
  const cleanDomain = await assertPublicDomain(domain);

  const [sslRes, domainRes, dnsRes] = await Promise.allSettled([
    checkSSL(cleanDomain),
    checkDomainExpiry(cleanDomain),
    checkDNS(cleanDomain),
  ]);

  const ssl = sslRes.status === 'fulfilled' ? sslRes.value : null;
  const domainExpiry = domainRes.status === 'fulfilled' ? domainRes.value : null;
  const dns = dnsRes.status === 'fulfilled' ? dnsRes.value : null;

  let score = 100;
  const findings: string[] = [];
  const recommendations: string[] = [];

  // Evaluate SSL
  if (!ssl) {
    score -= 40;
    findings.push('CRITICAL: HTTPS / TLS handshake failed or port 443 is unreachable.');
    recommendations.push('Configure valid TLS certificate immediately.');
  } else if (!ssl.valid) {
    score -= 50;
    findings.push(`CRITICAL: Certificate invalid or expired. Issuer: ${ssl.issuer}`);
    recommendations.push('Renew or replace the invalid certificate.');
  } else if (ssl.daysRemaining <= 14) {
    score -= 25;
    findings.push(`WARNING: SSL certificate expires in ${ssl.daysRemaining} days (${ssl.validTo}).`);
    recommendations.push('Trigger certificate autorenewal.');
  } else if (ssl.daysRemaining <= 30) {
    score -= 10;
    findings.push(`NOTICE: SSL certificate expires in ${ssl.daysRemaining} days.`);
  }

  // Evaluate Domain Expiration
  if (domainExpiry?.daysRemaining !== undefined) {
    if (domainExpiry.daysRemaining <= 14) {
      score -= 30;
      findings.push(`CRITICAL: Domain registration expires in ${domainExpiry.daysRemaining} days.`);
      recommendations.push('Renew domain with registrar to avoid hijacking or service outage.');
    } else if (domainExpiry.daysRemaining <= 45) {
      score -= 10;
      findings.push(`WARNING: Domain expires in ${domainExpiry.daysRemaining} days (${domainExpiry.expiresAt}).`);
      recommendations.push('Ensure autorenewal is enabled with your domain registrar.');
    }
  }

  // Evaluate DNS
  if (dns && !dns.resolves) {
    score -= 40;
    findings.push('CRITICAL: DNS failed to resolve to valid A or CNAME records.');
    recommendations.push('Audit authoritative nameservers.');
  }

  return {
    domain: cleanDomain,
    scannedAt: new Date().toISOString(),
    overallScore: Math.max(0, score),
    sslHealth: ssl ? (ssl.valid ? `${ssl.daysRemaining} days remaining` : 'INVALID') : 'FAILED',
    domainHealth: domainExpiry?.daysRemaining ? `${domainExpiry.daysRemaining} days remaining` : 'Unknown / Hidden',
    dnsHealth: dns?.resolves ? `Resolves (${dns.aRecords.length} A records)` : 'Failing',
    findings,
    recommendations,
  };
}

// CLI runner
async function main() {
  const domains = process.argv.slice(2).slice(0, 20).map((d) => { try { return normalizeDomain(d); } catch { console.error(`Skipping invalid domain: ${d}`); return ''; } }).filter(Boolean);
  if (domains.length === 0) {
    console.log('Usage: node --experimental-strip-types src/scanner-cli.ts <domain1> <domain2> ...');
    console.log('Example: node --experimental-strip-types src/scanner-cli.ts google.com github.com');
    process.exit(0);
  }

  console.log(`\n🔍 [Sentinel Audit Scanner] Scanning ${domains.length} domain(s)...\n`);

  for (const d of domains) {
    try {
      const report = await generateAuditReport(d);
      console.log(`====================================================`);
      console.log(`AUDIT REPORT: ${report.domain.toUpperCase()}`);
      console.log(`Overall Health Score: ${report.overallScore}/100`);
      console.log(`Scanned At: ${report.scannedAt}`);
      console.log(`----------------------------------------------------`);
      console.log(`• SSL Status:     ${report.sslHealth}`);
      console.log(`• Domain Status:  ${report.domainHealth}`);
      console.log(`• DNS Status:     ${report.dnsHealth}`);
      console.log(`----------------------------------------------------`);
      if (report.findings.length > 0) {
        console.log(`Findings:`);
        report.findings.forEach((f) => console.log(`  - ${f}`));
      } else {
        console.log(`Findings: No active expiration risks detected.`);
      }
      if (report.recommendations.length > 0) {
        console.log(`Recommendations:`);
        report.recommendations.forEach((r) => console.log(`  * ${r}`));
      }
      console.log(`====================================================\n`);
    } catch (err: any) {
      console.error(`Error auditing ${d}:`, err.message);
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => { console.error(err?.message || err); process.exit(1); });
}

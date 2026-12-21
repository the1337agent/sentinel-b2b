// src/server.ts
import * as http from "node:http";
import * as crypto2 from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { pathToFileURL as pathToFileURL3 } from "node:url";

// src/checkers/ssl.ts
import * as tls from "node:tls";

// src/security.ts
import * as dns from "node:dns/promises";
import * as net from "node:net";

class ValidationError extends Error {
  status = 400;
  constructor(message) {
    super(message);
    this.name = "ValidationError";
  }
}
var BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".intranet", ".lan", ".home", ".corp", ".onion", ".test", ".example", ".invalid"];
var LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function normalizeDomain(input) {
  if (typeof input !== "string")
    throw new ValidationError("domain must be a string");
  let d = input.trim().toLowerCase();
  if (!d || d.length > 253)
    throw new ValidationError("Invalid domain");
  d = d.replace(/^https?:\/\//, "");
  if (/[\s@_*\\]/.test(d))
    throw new ValidationError("Invalid domain");
  d = d.split("/")[0].split("?")[0].split("#")[0];
  if (d.includes(":"))
    throw new ValidationError("Ports are not allowed; provide a bare domain");
  if (d.endsWith("."))
    d = d.slice(0, -1);
  if (!d || d.length > 253)
    throw new ValidationError("Invalid domain");
  if (net.isIP(d))
    throw new ValidationError("IP addresses are not allowed; provide a public domain name");
  if (/^[0-9]+$/.test(d) || /^0x[0-9a-f]+$/.test(d) || /^[0-9.]+$/.test(d)) {
    throw new ValidationError("IP addresses are not allowed; provide a public domain name");
  }
  if (d === "localhost" || BLOCKED_SUFFIXES.some((s) => d.endsWith(s))) {
    throw new ValidationError("Internal or reserved domains are not allowed");
  }
  const labels = d.split(".");
  if (labels.length < 2)
    throw new ValidationError("Provide a fully qualified public domain (e.g. example.com)");
  for (const label of labels) {
    if (!LABEL.test(label))
      throw new ValidationError("Invalid domain");
  }
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld) && !tld.startsWith("xn--"))
    throw new ValidationError("Invalid domain");
  return d;
}
function ipv4ToInt(ip) {
  return ip.split(".").reduce((acc, p) => (acc << 8) + Number(p) >>> 0, 0);
}
function inV4(ip, base, bits) {
  const mask = bits === 0 ? 0 : 4294967295 << 32 - bits >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base) & mask);
}
var PRIVATE_V4 = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4]
];
function isPrivateIp(ip) {
  if (net.isIPv4(ip))
    return PRIVATE_V4.some(([b, bits]) => inV4(ip, b, bits));
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::")
      return true;
    const mapped = lower.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/) || lower.match(/^::(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped)
      return isPrivateIp(mapped[1]);
    const first = parseInt(lower.split(":")[0] || "0", 16);
    if ((first & 65472) === 65152)
      return true;
    if ((first & 65024) === 64512)
      return true;
    if ((first & 65280) === 65280)
      return true;
    if (lower.startsWith("2001:db8:") || lower === "2001:db8::")
      return true;
    if (lower.startsWith("64:ff9b:"))
      return true;
    return false;
  }
  return true;
}
async function resolvePublicAddresses(domain) {
  let addrs;
  try {
    addrs = await dns.lookup(domain, { all: true, verbatim: true });
  } catch {
    throw new ValidationError("Domain does not resolve");
  }
  if (!addrs.length)
    throw new ValidationError("Domain does not resolve");
  const allowFakeIp = process.env.SENTINEL_ALLOW_FAKE_IP_DNS === "true";
  for (const { address } of addrs) {
    if (isPrivateIp(address)) {
      if (allowFakeIp && net.isIPv4(address) && inV4(address, "198.18.0.0", 15))
        continue;
      throw new ValidationError("Domain resolves to a non-public address and cannot be scanned");
    }
  }
  return addrs;
}
async function assertPublicDomain(input) {
  const domain = normalizeDomain(input);
  await resolvePublicAddresses(domain);
  return domain;
}
var EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
function validateEmail(input) {
  if (typeof input !== "string")
    throw new ValidationError("email must be a string");
  const email = input.trim().toLowerCase();
  if (email.length > 254 || !EMAIL_RE.test(email))
    throw new ValidationError("Invalid email address");
  normalizeDomain(email.split("@")[1]);
  return email;
}
function validateWebhookUrl(input) {
  if (typeof input !== "string" || input.length > 2048)
    throw new ValidationError("Invalid webhook URL");
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new ValidationError("Invalid webhook URL");
  }
  if (url.username || url.password)
    throw new ValidationError("Webhook URL must not contain credentials");
  const isLocalDev = url.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
  if (url.protocol !== "https:" && !isLocalDev)
    throw new ValidationError("Webhook URL must use https");
  if (!isLocalDev)
    normalizeDomain(url.hostname);
  if (url.port && url.port !== "443" && !isLocalDev)
    throw new ValidationError("Webhook URL port not allowed");
  return url.toString();
}

class RateLimiter {
  hits = new Map;
  limit;
  windowMs;
  constructor(limit, windowMs = 60000) {
    this.limit = limit;
    this.windowMs = windowMs;
  }
  check(key, now = Date.now()) {
    if (this.hits.size > 1e4) {
      for (const [k, v] of this.hits)
        if (v.resetAt <= now)
          this.hits.delete(k);
    }
    const entry = this.hits.get(key);
    if (!entry || entry.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + this.windowMs });
      return 0;
    }
    entry.count += 1;
    if (entry.count > this.limit)
      return Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
    return 0;
  }
}
function clientIp(req) {
  if (process.env.TRUST_PROXY === "true") {
    const xff = req.headers["x-forwarded-for"];
    const first = (Array.isArray(xff) ? xff[0] : xff)?.toString().split(",")[0]?.trim();
    if (first && net.isIP(first))
      return first;
  }
  return req.socket?.remoteAddress || "unknown";
}

// src/checkers/ssl.ts
var ALLOWED_PORTS = new Set([443, 8443]);
async function checkSSL(domain, options = {}) {
  const cleanDomain = normalizeDomain(domain);
  const port = options.port ?? 443;
  if (!ALLOWED_PORTS.has(port))
    throw new ValidationError("Only ports 443 and 8443 can be checked");
  const timeoutMs = Math.min(Math.max(options.timeoutMs ?? 6000, 500), 1e4);
  const addresses = await resolvePublicAddresses(cleanDomain);
  const target = addresses[0];
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn) => {
      if (!settled) {
        settled = true;
        fn();
      }
    };
    const socket = tls.connect({ host: target.address, port, servername: cleanDomain, rejectUnauthorized: false }, () => {
      try {
        const cert = socket.getPeerCertificate();
        if (!cert || Object.keys(cert).length === 0) {
          socket.destroy();
          return done(() => reject(new Error("No peer certificate returned")));
        }
        const validTo = new Date(cert.valid_to);
        const validFrom = new Date(cert.valid_from);
        const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / 86400000);
        const issuer = typeof cert.issuer === "object" ? cert.issuer.O || cert.issuer.CN || "Unknown" : String(cert.issuer);
        const subject = typeof cert.subject === "object" ? cert.subject.CN || cleanDomain : String(cert.subject);
        const info = {
          valid: socket.authorized && daysRemaining > 0,
          issuer: String(issuer).slice(0, 200),
          subject: String(subject).slice(0, 200),
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          daysRemaining,
          fingerprint: cert.fingerprint256,
          protocol: socket.getProtocol() || undefined
        };
        socket.end();
        done(() => resolve(info));
      } catch (err) {
        socket.destroy();
        done(() => reject(err));
      }
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      done(() => reject(new Error("TLS connection timeout")));
    });
    socket.on("error", (err) => {
      socket.destroy();
      done(() => reject(err));
    });
  });
}

// src/checkers/domain.ts
async function checkDomainExpiry(domain, options = {}) {
  const cleanDomain = normalizeDomain(domain);
  const timeoutMs = Math.min(Math.max(options.timeoutMs ?? 6000, 500), 1e4);
  const controller = new AbortController;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(cleanDomain)}`, {
      headers: { Accept: "application/rdap+json, application/json", "User-Agent": "SentinelB2B-Monitor/1.0" },
      signal: controller.signal,
      redirect: "follow"
    });
    if (!response.ok)
      return { domain: cleanDomain, rdapAvailable: false };
    const text = (await response.text()).slice(0, 262144);
    const data = JSON.parse(text);
    let expiresAt;
    if (Array.isArray(data.events)) {
      const ev = data.events.find((e) => e.eventAction === "expiration" || e.eventAction === "registration expiration");
      if (ev?.eventDate && !Number.isNaN(Date.parse(ev.eventDate)))
        expiresAt = new Date(ev.eventDate).toISOString();
    }
    let registrar;
    if (Array.isArray(data.entities)) {
      const reg = data.entities.find((e) => Array.isArray(e.roles) && e.roles.includes("registrar"));
      const fn = reg?.vcardArray?.[1]?.find((item) => item[0] === "fn");
      if (typeof fn?.[3] === "string")
        registrar = fn[3].slice(0, 200);
    }
    return {
      domain: cleanDomain,
      registrar,
      expiresAt,
      daysRemaining: expiresAt ? Math.floor((Date.parse(expiresAt) - Date.now()) / 86400000) : undefined,
      status: Array.isArray(data.status) ? data.status.filter((s) => typeof s === "string").slice(0, 20) : [],
      rdapAvailable: true
    };
  } catch {
    return { domain: cleanDomain, rdapAvailable: false };
  } finally {
    clearTimeout(timer);
  }
}

// src/checkers/dns.ts
import * as dns2 from "node:dns/promises";
function withTimeout(p, ms, fallback) {
  return Promise.race([p, new Promise((r) => setTimeout(() => r(fallback), ms))]);
}
async function checkDNS(domain, timeoutMs = 5000) {
  const cleanDomain = normalizeDomain(domain);
  const start = Date.now();
  const [a, cname, mx] = await Promise.all([
    withTimeout(dns2.resolve4(cleanDomain).catch(() => []), timeoutMs, []),
    withTimeout(dns2.resolveCname(cleanDomain).catch(() => []), timeoutMs, []),
    withTimeout(dns2.resolveMx(cleanDomain).catch(() => []), timeoutMs, [])
  ]);
  const aRecords = a.filter((ip) => !isPrivateIp(ip)).slice(0, 20);
  const cnameRecords = cname.map((c) => String(c).slice(0, 253)).slice(0, 20);
  const mxRecords = mx.map((m) => `${String(m.exchange).slice(0, 253)} (pri: ${m.priority})`).slice(0, 20);
  return {
    resolves: aRecords.length > 0 || cnameRecords.length > 0,
    aRecords,
    cnameRecords,
    mxRecords,
    responseTimeMs: Date.now() - start
  };
}

// src/scanner-cli.ts
import { pathToFileURL } from "node:url";
async function generateAuditReport(domain) {
  const cleanDomain = await assertPublicDomain(domain);
  const [sslRes, domainRes, dnsRes] = await Promise.allSettled([
    checkSSL(cleanDomain),
    checkDomainExpiry(cleanDomain),
    checkDNS(cleanDomain)
  ]);
  const ssl = sslRes.status === "fulfilled" ? sslRes.value : null;
  const domainExpiry = domainRes.status === "fulfilled" ? domainRes.value : null;
  const dns = dnsRes.status === "fulfilled" ? dnsRes.value : null;
  let score = 100;
  const findings = [];
  const recommendations = [];
  if (!ssl) {
    score -= 40;
    findings.push("CRITICAL: HTTPS / TLS handshake failed or port 443 is unreachable.");
    recommendations.push("Configure valid TLS certificate immediately.");
  } else if (!ssl.valid) {
    score -= 50;
    findings.push(`CRITICAL: Certificate invalid or expired. Issuer: ${ssl.issuer}`);
    recommendations.push("Renew or replace the invalid certificate.");
  } else if (ssl.daysRemaining <= 14) {
    score -= 25;
    findings.push(`WARNING: SSL certificate expires in ${ssl.daysRemaining} days (${ssl.validTo}).`);
    recommendations.push("Trigger certificate autorenewal.");
  } else if (ssl.daysRemaining <= 30) {
    score -= 10;
    findings.push(`NOTICE: SSL certificate expires in ${ssl.daysRemaining} days.`);
  }
  if (domainExpiry?.daysRemaining !== undefined) {
    if (domainExpiry.daysRemaining <= 14) {
      score -= 30;
      findings.push(`CRITICAL: Domain registration expires in ${domainExpiry.daysRemaining} days.`);
      recommendations.push("Renew domain with registrar to avoid hijacking or service outage.");
    } else if (domainExpiry.daysRemaining <= 45) {
      score -= 10;
      findings.push(`WARNING: Domain expires in ${domainExpiry.daysRemaining} days (${domainExpiry.expiresAt}).`);
      recommendations.push("Ensure autorenewal is enabled with your domain registrar.");
    }
  }
  if (dns && !dns.resolves) {
    score -= 40;
    findings.push("CRITICAL: DNS failed to resolve to valid A or CNAME records.");
    recommendations.push("Audit authoritative nameservers.");
  }
  return {
    domain: cleanDomain,
    scannedAt: new Date().toISOString(),
    overallScore: Math.max(0, score),
    sslHealth: ssl ? ssl.valid ? `${ssl.daysRemaining} days remaining` : "INVALID" : "FAILED",
    domainHealth: domainExpiry?.daysRemaining ? `${domainExpiry.daysRemaining} days remaining` : "Unknown / Hidden",
    dnsHealth: dns?.resolves ? `Resolves (${dns.aRecords.length} A records)` : "Failing",
    findings,
    recommendations
  };
}
async function main() {
  const domains = process.argv.slice(2).slice(0, 20).map((d) => {
    try {
      return normalizeDomain(d);
    } catch {
      console.error(`Skipping invalid domain: ${d}`);
      return "";
    }
  }).filter(Boolean);
  if (domains.length === 0) {
    console.log("Usage: node --experimental-strip-types src/scanner-cli.ts <domain1> <domain2> ...");
    console.log("Example: node --experimental-strip-types src/scanner-cli.ts google.com github.com");
    process.exit(0);
  }
  console.log(`
\uD83D\uDD0D [Sentinel Audit Scanner] Scanning ${domains.length} domain(s)...
`);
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
      console.log(`====================================================
`);
    } catch (err) {
      console.error(`Error auditing ${d}:`, err.message);
    }
  }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err?.message || err);
    process.exit(1);
  });
}

// src/alerts/dispatcher.ts
async function postJson(url, payload) {
  let safe;
  try {
    safe = validateWebhookUrl(url);
  } catch {
    console.error("[AlertDispatcher] Blocked unsafe webhook URL");
    return false;
  }
  try {
    const res = await fetch(safe, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload), signal: AbortSignal.timeout(5000), redirect: "error" });
    return res.ok;
  } catch {
    console.error("[AlertDispatcher] Webhook delivery failed");
    return false;
  }
}
async function dispatchSlackAlert(slackWebhookUrl, alert) {
  const colorMap = {
    info: "#2eb886",
    warning: "#f2c744",
    critical: "#e01e5a",
    resolved: "#2eb886"
  };
  const payload = {
    attachments: [
      {
        color: colorMap[alert.severity] || "#333333",
        blocks: [
          {
            type: "header",
            text: {
              type: "plain_text",
              text: `\uD83D\uDEA8 ${alert.title}`,
              emoji: true
            }
          },
          {
            type: "section",
            fields: [
              {
                type: "mrkdwn",
                text: `*Domain:*
\`${alert.domain}\``
              },
              {
                type: "mrkdwn",
                text: `*Severity:*
*${alert.severity.toUpperCase()}*`
              }
            ]
          },
          {
            type: "section",
            text: {
              type: "mrkdwn",
              text: `*Summary:*
${alert.summary}`
            }
          },
          {
            type: "section",
            text: {
              type: "mrkdwn",
              text: `*Recommended Action:*
${alert.recommendedAction}`
            }
          },
          {
            type: "context",
            elements: [
              {
                type: "mrkdwn",
                text: `Sentinel B2B Autonomous Alert • ${new Date(alert.timestamp).toUTCString()}`
              }
            ]
          }
        ]
      }
    ]
  };
  return postJson(slackWebhookUrl, payload);
}
async function dispatchGenericWebhook(webhookUrl, alert) {
  return postJson(webhookUrl, { event: "sentinel.alert", data: alert });
}
async function dispatchAlert(target, alert) {
  console.log(`[ALERT] [${alert.severity.toUpperCase()}] ${alert.domain} -> ${alert.title}`);
  const dispatches = [];
  if (target.slackWebhookUrl) {
    dispatches.push(dispatchSlackAlert(target.slackWebhookUrl, alert));
  }
  if (target.webhookUrl) {
    dispatches.push(dispatchGenericWebhook(target.webhookUrl, alert));
  }
  await Promise.allSettled(dispatches);
}

// src/engine.ts
import { pathToFileURL as pathToFileURL2 } from "node:url";
async function checkTarget(target) {
  let domain;
  try {
    domain = normalizeDomain(target?.domain);
    if (target.port !== undefined && ![443, 8443].includes(target.port))
      throw new ValidationError("Only ports 443 and 8443 can be checked");
  } catch (err) {
    return { targetId: String(target?.id ?? ""), domain: String(target?.domain ?? ""), checkedAt: new Date().toISOString(), status: "critical", issues: [err instanceof Error ? err.message : "Invalid target"] };
  }
  target = { ...target, domain };
  const issues = [];
  let status = "healthy";
  const [sslRes, domainRes, dnsRes] = await Promise.allSettled([
    checkSSL(target.domain, { port: target.port || 443 }),
    checkDomainExpiry(target.domain),
    checkDNS(target.domain)
  ]);
  const ssl = sslRes.status === "fulfilled" ? sslRes.value : undefined;
  const domainExpiry = domainRes.status === "fulfilled" ? domainRes.value : undefined;
  const dns = dnsRes.status === "fulfilled" ? dnsRes.value : undefined;
  if (dns && !dns.resolves) {
    status = "critical";
    issues.push(`DNS Resolution Failure: ${target.domain} does not resolve to any active IP or CNAME.`);
  }
  if (!ssl) {
    status = "critical";
    issues.push(`SSL Connection Failed: Unable to establish secure TLS handshake on port ${target.port || 443}.`);
  } else if (!ssl.valid) {
    status = "critical";
    issues.push(`Invalid SSL Certificate: Certificate is expired, untrusted, or has hostname mismatch.`);
  } else {
    if (ssl.daysRemaining <= 3) {
      status = "critical";
      issues.push(`CRITICAL: SSL certificate expires in ${ssl.daysRemaining} days (expires ${ssl.validTo}).`);
    } else if (ssl.daysRemaining <= 14) {
      if (status !== "critical")
        status = "warning";
      issues.push(`WARNING: SSL certificate expires in ${ssl.daysRemaining} days (expires ${ssl.validTo}).`);
    }
  }
  if (domainExpiry && domainExpiry.daysRemaining !== undefined) {
    if (domainExpiry.daysRemaining <= 7) {
      status = "critical";
      issues.push(`CRITICAL: Domain registration expires in ${domainExpiry.daysRemaining} days.`);
    } else if (domainExpiry.daysRemaining <= 30) {
      if (status !== "critical")
        status = "warning";
      issues.push(`WARNING: Domain registration expires in ${domainExpiry.daysRemaining} days.`);
    }
  }
  const result = {
    targetId: target.id,
    domain: target.domain,
    checkedAt: new Date().toISOString(),
    status,
    ssl,
    domainExpiry,
    dns,
    issues
  };
  if (status === "warning" || status === "critical") {
    const alert = {
      severity: status,
      domain: target.domain,
      title: `${status.toUpperCase()} Alert: Action Required for ${target.domain}`,
      summary: issues.join(`
`),
      details: issues,
      timestamp: result.checkedAt,
      recommendedAction: status === "critical" ? "Immediate renewal or reconfiguration required within 24-72 hours to prevent downtime." : "Review certificate auto-renewal settings or domain registrar autorenew status."
    };
    await dispatchAlert(target, alert);
  }
  return result;
}
async function runMonitoringCycle(targets) {
  console.log(`[Sentinel Engine] Starting monitoring cycle for ${targets.length} targets...`);
  const results = await Promise.all(targets.map((t) => checkTarget(t)));
  const criticals = results.filter((r) => r.status === "critical").length;
  const warnings = results.filter((r) => r.status === "warning").length;
  const healthy = results.filter((r) => r.status === "healthy").length;
  console.log(`[Sentinel Engine] Cycle complete: ${healthy} Healthy, ${warnings} Warning, ${criticals} Critical.`);
  return results;
}
if (process.argv[1] && import.meta.url === pathToFileURL2(process.argv[1]).href) {
  const sampleTargets = [
    {
      id: "target-1",
      organizationId: "org-demo",
      domain: "google.com",
      alertThresholdDays: [30, 14, 7, 3]
    },
    {
      id: "target-2",
      organizationId: "org-demo",
      domain: "github.com",
      alertThresholdDays: [30, 14, 7, 3]
    },
    {
      id: "target-3",
      organizationId: "org-demo",
      domain: "expired.badssl.com",
      alertThresholdDays: [30, 14, 7, 3]
    }
  ];
  runMonitoringCycle(sampleTargets).then((results) => {
    console.log(`
--- Check Results Summary ---`);
    for (const r of results) {
      console.log(`[${r.status.toUpperCase()}] ${r.domain} | Issues: ${r.issues.length ? r.issues.join("; ") : "None"}`);
      if (r.ssl) {
        console.log(`  SSL: ${r.ssl.daysRemaining} days remaining (Issuer: ${r.ssl.issuer})`);
      }
      if (r.domainExpiry?.expiresAt) {
        console.log(`  Domain: ${r.domainExpiry.daysRemaining} days remaining (Registrar: ${r.domainExpiry.registrar || "N/A"})`);
      }
    }
  });
}

// src/billing/stripe.ts
import * as crypto from "node:crypto";
function verifyStripeSignature(rawBody, sigHeader, secret, toleranceSeconds = 300) {
  if (!sigHeader || !secret)
    return false;
  let timestamp;
  const signatures = [];
  for (const item of sigHeader.split(",")) {
    const eq = item.indexOf("=");
    if (eq < 1)
      continue;
    const key = item.slice(0, eq).trim();
    const val = item.slice(eq + 1).trim();
    if (key === "t")
      timestamp = val;
    if (key === "v1" && val)
      signatures.push(val);
  }
  const expectedSig = signatures[0];
  if (!timestamp || !expectedSig)
    return false;
  const now = Math.floor(Date.now() / 1000);
  const ts = parseInt(timestamp, 10);
  if (isNaN(ts) || Math.abs(now - ts) > toleranceSeconds) {
    return false;
  }
  const payload = `${timestamp}.${rawBody}`;
  const computedSig = crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex");
  const computed = Buffer.from(computedSig, "utf8");
  return signatures.some((sig) => {
    const candidate = Buffer.from(sig, "utf8");
    return candidate.length === computed.length && crypto.timingSafeEqual(computed, candidate);
  });
}

// src/landing.ts
function landingHtml(nonce) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel B2B — SSL, domain &amp; DNS expiry monitoring</title>
<meta name="description" content="Early-access monitoring for SSL certificates, domain registrations and DNS. Run a free scan of any public domain.">
<style nonce="${nonce}">
:root{color-scheme:light dark}*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;line-height:1.55}
main{max-width:880px;margin:0 auto;padding:2rem 1.25rem 4rem}
h1{font-size:2.1rem;line-height:1.15;margin:.4rem 0}h2{margin-top:2.4rem}
.badge{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:.1rem .7rem;font-size:.85rem}
.card{border:1px solid #8886;border-radius:12px;padding:1.25rem;margin:1rem 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem}
.price{font-size:2rem;font-weight:700}input,button{font:inherit;padding:.65rem .8rem;border-radius:8px}
input{width:100%;margin:.35rem 0 .8rem;border:1px solid #8888;background:transparent;color:inherit}
button{cursor:pointer;border:0;background:#2563eb;color:#fff;font-weight:600}
button.secondary{background:transparent;color:inherit;border:1px solid #8888}
pre{white-space:pre-wrap;word-break:break-word;background:#8882;padding:1rem;border-radius:8px}
.muted{opacity:.75;font-size:.95rem}.hp{position:absolute;left:-9999px}
</style></head><body><main>
<span class="badge">Early access</span>
<h1>Know before a certificate, domain, or DNS record takes a site down.</h1>
<p>Sentinel B2B checks SSL expiry, domain registration expiry, and DNS resolution for the domains you manage, and alerts you before they lapse. It is in early access: the free scanner below works today, paid monitoring is being onboarded in small batches — no fake logos, no invented customers.</p>

<section class="card" aria-labelledby="scan-h"><h2 id="scan-h">Free domain scan</h2>
<form id="scan-form"><label for="domain">Public domain</label>
<input id="domain" name="domain" placeholder="example.com" autocomplete="off" required maxlength="253">
<button type="submit">Run free scan</button></form>
<p id="scan-status" class="muted" role="status"></p><pre id="scan-result" hidden></pre></section>

<h2>Pricing</h2>
<div class="grid">
<section class="card"><h3>Starter</h3><p class="price">$49<span class="muted">/mo</span></p>
<ul><li>Up to 50 domains</li><li>SSL, domain-expiry &amp; DNS checks</li><li>Email alerts</li></ul>
<button data-plan="starter">Start with Starter</button></section>
<section class="card"><h3>Growth</h3><p class="price">$99<span class="muted">/mo</span></p>
<ul><li>Up to 250 domains</li><li>SSL, domain-expiry &amp; DNS checks</li><li>Email + webhook alerts</li></ul>
<button data-plan="growth">Start with Growth</button></section>
</div>
<p id="checkout-status" class="muted" role="status"></p>

<section class="card" aria-labelledby="wait-h"><h2 id="wait-h">Join the early-access list</h2>
<form id="lead-form"><label for="email">Work email</label>
<input id="email" name="email" type="email" placeholder="you@company.com" required maxlength="254">
<label for="lead-domain">Domain you would monitor first (optional)</label>
<input id="lead-domain" name="domain" placeholder="example.com" maxlength="253">
<input class="hp" name="website" tabindex="-1" autocomplete="off" aria-hidden="true">
<button type="submit">Request early access</button></form>
<p id="lead-status" class="muted" role="status"></p></section>

<h2>What it checks</h2>
<ul><li><strong>SSL/TLS:</strong> certificate validity and days remaining.</li>
<li><strong>Domain:</strong> registration expiry via RDAP, where the registry publishes it.</li>
<li><strong>DNS:</strong> whether the domain still resolves.</li></ul>
<p class="muted">Scans only run against public domains. Private, internal, and IP-address targets are rejected.</p>
<footer><p>Questions: <a href="mailto:tyler@aipicksup.com">tyler@aipicksup.com</a></p></footer>
</main>
<script nonce="${nonce}">
const $=(id)=>document.getElementById(id);
async function postJson(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});let d={};try{d=await r.json()}catch(e){}return{r,d}}
$('scan-form').addEventListener('submit',async(e)=>{e.preventDefault();$('scan-status').textContent='Scanning…';$('scan-result').hidden=true;
 const{r,d}=await postJson('/api/scan',{domain:$('domain').value.trim()});
 if(!r.ok){$('scan-status').textContent=d.error||'Scan failed. Check the domain and try again.';return}
 $('scan-status').textContent='Scan complete for '+d.domain;
 const lines=['Overall score: '+d.overallScore+'/100','SSL: '+d.sslHealth,'Domain expiry: '+d.domainHealth,'DNS: '+d.dnsHealth];
 if(d.findings&&d.findings.length)lines.push('','Findings:',...d.findings.map(f=>'- '+f));
 else lines.push('','No active expiration risks detected.');
 if(d.recommendations&&d.recommendations.length)lines.push('','Recommendations:',...d.recommendations.map(x=>'- '+x));
 $('scan-result').textContent=lines.join('\\n');$('scan-result').hidden=false;});
document.querySelectorAll('[data-plan]').forEach(b=>b.addEventListener('click',async()=>{
 $('checkout-status').textContent='Opening checkout…';
 const{r,d}=await postJson('/api/checkout',{plan:b.dataset.plan,email:$('email').value.trim()||undefined});
 if(r.ok&&d.url){location.href=d.url;return}
 $('checkout-status').textContent=d.error||'Checkout is not open yet — join the early-access list below.';
 $('email').focus();}));
$('lead-form').addEventListener('submit',async(e)=>{e.preventDefault();
 const body={email:$('email').value.trim(),domain:$('lead-domain').value.trim()||undefined,website:e.target.website.value};
 const{r,d}=await postJson('/api/leads',body);
 $('lead-status').textContent=r.ok?'Thanks — you are on the early-access list. We will email you when onboarding opens.':(d.error||'Could not save that. Try again.');});
</script></body></html>`;
}

// src/server.ts
var isProd = () => false;
var envInt = (name, fallback) => {
  const n = parseInt(process.env[name] || "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};
function securityHeaders(res, nonce) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Content-Security-Policy", nonce ? `default-src 'self'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'` : "default-src 'none'; frame-ancestors 'none'");
  if (isProd())
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
}
function applyCors(req, res) {
  const origin = req.headers.origin;
  const allowed = (process.env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  res.setHeader("Vary", "Origin");
  if (origin && allowed.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Api-Key");
    res.setHeader("Access-Control-Max-Age", "600");
    return true;
  }
  return false;
}
function sendJson(req, res, status, data) {
  securityHeaders(res);
  applyCors(req, res);
  const body = JSON.stringify(data);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": Buffer.byteLength(body), "Cache-Control": "no-store" });
  res.end(req.method === "HEAD" ? undefined : body);
}
function sendText(req, res, status, body, type, nonce) {
  securityHeaders(res, nonce);
  applyCors(req, res);
  res.writeHead(status, { "Content-Type": type, "Content-Length": Buffer.byteLength(body) });
  res.end(req.method === "HEAD" ? undefined : body);
}

class HttpError extends Error {
  status;
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
function parseBody(req, maxBytes) {
  const type = (req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
  if (type !== "application/json")
    return Promise.reject(new HttpError(415, "Content-Type must be application/json"));
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    const timer = setTimeout(() => {
      req.destroy();
      reject(new HttpError(408, "Request timed out"));
    }, 1e4);
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > 1048576) {
        clearTimeout(timer);
        req.destroy();
        reject(new HttpError(413, "Payload too large"));
        return;
      }
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      if (!tooLarge)
        chunks.push(chunk);
    });
    req.on("end", () => {
      clearTimeout(timer);
      if (tooLarge)
        return reject(new HttpError(413, "Payload too large"));
      const raw = Buffer.concat(chunks).toString("utf8");
      try {
        resolve({ raw, json: raw ? JSON.parse(raw) : {} });
      } catch {
        reject(new HttpError(400, "Invalid JSON body"));
      }
    });
    req.on("error", () => {
      clearTimeout(timer);
      reject(new HttpError(400, "Could not read request body"));
    });
  });
}
function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto2.timingSafeEqual(ba, bb);
}
function publicBaseUrl(req) {
  const configured = process.env.PUBLIC_BASE_URL?.replace(/\/$/, "");
  if (configured)
    return configured;
  const host = String(req.headers.host || "localhost:3000");
  if (!/^[a-z0-9.-]+(:\d+)?$/i.test(host))
    return "http://localhost:3000";
  const proto = isProd() ? "https" : "http";
  return `${proto}://${host}`;
}
function createServer2(options = {}) {
  const limiters = {
    scan: new RateLimiter(options.rateLimits?.scan ?? envInt("RATE_LIMIT_SCAN_PER_MIN", 10)),
    leads: new RateLimiter(options.rateLimits?.leads ?? envInt("RATE_LIMIT_LEADS_PER_MIN", 5)),
    checkout: new RateLimiter(options.rateLimits?.checkout ?? envInt("RATE_LIMIT_CHECKOUT_PER_MIN", 10)),
    api: new RateLimiter(options.rateLimits?.api ?? envInt("RATE_LIMIT_API_PER_MIN", 60))
  };
  const fetchFn = options.fetchFn ?? fetch;
  const rateLimited = (req, res, bucket) => {
    const wait = limiters[bucket].check(`${bucket}:${clientIp(req)}`);
    if (wait > 0) {
      res.setHeader("Retry-After", String(wait));
      sendJson(req, res, 429, { error: "Too many requests. Please try again shortly." });
      return true;
    }
    return false;
  };
  const server = http.createServer(async (req, res) => {
    const requestId = crypto2.randomUUID();
    res.setHeader("X-Request-Id", requestId);
    try {
      const url = new URL(req.url || "/", "http://internal");
      const route = url.pathname;
      if (req.method === "OPTIONS") {
        securityHeaders(res);
        const corsOk = applyCors(req, res);
        res.writeHead(corsOk ? 204 : 403);
        return res.end();
      }
      if ((req.method === "GET" || req.method === "HEAD") && route === "/") {
        const nonce = crypto2.randomBytes(16).toString("base64");
        return sendText(req, res, 200, landingHtml(nonce), "text/html; charset=utf-8", nonce);
      }
      if ((req.method === "GET" || req.method === "HEAD") && route === "/health") {
        return sendJson(req, res, 200, { status: "ok", service: "sentinel-b2b", timestamp: new Date().toISOString() });
      }
      if ((req.method === "GET" || req.method === "HEAD") && route === "/robots.txt") {
        return sendText(req, res, 200, `User-agent: *
Allow: /
Disallow: /api/
Sitemap: ${publicBaseUrl(req)}/sitemap.xml
`, "text/plain; charset=utf-8");
      }
      if ((req.method === "GET" || req.method === "HEAD") && route === "/sitemap.xml") {
        const base = publicBaseUrl(req).replace(/&/g, "&amp;").replace(/</g, "&lt;");
        return sendText(req, res, 200, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${base}/</loc></url></urlset>
`, "application/xml; charset=utf-8");
      }
      if (req.method === "POST" && route === "/api/scan") {
        if (rateLimited(req, res, "scan"))
          return;
        const { json } = await parseBody(req, 16384);
        const domain = normalizeDomain(json?.domain);
        const report = await Promise.race([
          generateAuditReport(domain),
          new Promise((_, reject) => setTimeout(() => reject(new HttpError(504, "Scan timed out. Please try again.")), 20000))
        ]);
        return sendJson(req, res, 200, report);
      }
      if (req.method === "POST" && route === "/api/leads") {
        if (rateLimited(req, res, "leads"))
          return;
        const { json } = await parseBody(req, 16384);
        if (json?.website)
          return sendJson(req, res, 200, { ok: true });
        const email = validateEmail(json?.email);
        const domain = json?.domain ? normalizeDomain(json.domain) : undefined;
        const lead = { email, domain, source: typeof json?.source === "string" ? json.source.slice(0, 64) : "landing", capturedAt: new Date().toISOString() };
        const leadsFile = options.leadsFile || process.env.LEADS_FILE || path.join(process.cwd(), "data", "leads.jsonl");
        await fs.mkdir(path.dirname(leadsFile), { recursive: true });
        await fs.appendFile(leadsFile, JSON.stringify(lead) + `
`, { encoding: "utf8", mode: 384 });
        const webhook = process.env.LEAD_WEBHOOK_URL;
        if (webhook) {
          try {
            const safe = validateWebhookUrl(webhook);
            await fetchFn(safe, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event: "sentinel.lead", data: lead }), signal: AbortSignal.timeout(3000), redirect: "error" });
          } catch {
            console.error(`[${requestId}] Lead webhook delivery failed (lead still stored)`);
          }
        }
        return sendJson(req, res, 201, { ok: true, message: "You are on the early-access list." });
      }
      if (req.method === "POST" && route === "/api/checkout") {
        if (rateLimited(req, res, "checkout"))
          return;
        const { json } = await parseBody(req, 16384);
        const plan = json?.plan;
        if (plan !== "starter" && plan !== "growth")
          throw new ValidationError("plan must be 'starter' or 'growth'");
        const email = json?.email ? validateEmail(json.email) : undefined;
        const secretKey = process.env.STRIPE_SECRET_KEY || "";
        const priceId = plan === "starter" ? process.env.STRIPE_PRICE_STARTER : process.env.STRIPE_PRICE_GROWTH;
        if (!secretKey || !priceId) {
          return sendJson(req, res, 503, { error: "Checkout is not open yet. Join the early-access list below, or email tyler@aipicksup.com.", waitlist: true });
        }
        if (!secretKey.startsWith("sk_test_") && process.env.ALLOW_LIVE_STRIPE !== "true") {
          console.error(`[${requestId}] Refusing non-test Stripe key without ALLOW_LIVE_STRIPE=true`);
          return sendJson(req, res, 503, { error: "Checkout is not open yet. Join the early-access list below, or email tyler@aipicksup.com.", waitlist: true });
        }
        const base = publicBaseUrl(req);
        const form = new URLSearchParams({
          mode: "subscription",
          "line_items[0][price]": priceId,
          "line_items[0][quantity]": "1",
          success_url: `${base}/?checkout=success`,
          cancel_url: `${base}/?checkout=cancelled`,
          "metadata[plan]": plan
        });
        if (email)
          form.set("customer_email", email);
        let stripeRes;
        try {
          stripeRes = await fetchFn("https://api.stripe.com/v1/checkout/sessions", {
            method: "POST",
            headers: { Authorization: `Bearer ${secretKey}`, "Content-Type": "application/x-www-form-urlencoded" },
            body: form.toString(),
            signal: AbortSignal.timeout(1e4)
          });
        } catch {
          return sendJson(req, res, 502, { error: "Could not reach the payment provider. Please try again." });
        }
        const data = await stripeRes.json().catch(() => ({}));
        if (!stripeRes.ok || typeof data?.url !== "string") {
          console.error(`[${requestId}] Stripe checkout failed with status ${stripeRes.status}`);
          return sendJson(req, res, 502, { error: "Could not create a checkout session. Please try again." });
        }
        return sendJson(req, res, 200, { url: data.url, sessionId: data.id });
      }
      if (req.method === "POST" && route === "/api/check") {
        if (rateLimited(req, res, "api"))
          return;
        const apiKey = process.env.CHECK_API_KEY || process.env.API_KEY || "";
        if (!apiKey) {
          if (isProd())
            return sendJson(req, res, 503, { error: "Check API is not configured." });
        } else {
          const presented = String(req.headers["x-api-key"] || "").trim() || String(req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim();
          if (!presented || !timingSafeEqualStr(presented, apiKey)) {
            return sendJson(req, res, 401, { error: "Unauthorized" });
          }
        }
        const { json } = await parseBody(req, 16384);
        const target = {
          id: typeof json?.id === "string" ? json.id.slice(0, 128) : "adhoc",
          organizationId: typeof json?.organizationId === "string" ? json.organizationId.slice(0, 128) : "adhoc",
          domain: normalizeDomain(json?.domain),
          port: json?.port,
          alertThresholdDays: Array.isArray(json?.alertThresholdDays) ? json.alertThresholdDays.filter((n) => Number.isFinite(n)).slice(0, 10) : [30, 14, 7, 3]
        };
        if (target.port !== undefined && ![443, 8443].includes(target.port))
          throw new ValidationError("Only ports 443 and 8443 can be checked");
        const result = await checkTarget(target);
        return sendJson(req, res, 200, result);
      }
      if (req.method === "POST" && route === "/api/webhooks/stripe") {
        const { raw, json } = await parseBody(req, 262144);
        const secret = process.env.STRIPE_WEBHOOK_SECRET || "";
        if (!secret) {
          if (isProd()) {
            console.error(`[${requestId}] Stripe webhook rejected: secret not configured in production`);
            return sendJson(req, res, 503, { error: "Webhook not configured" });
          }
          console.warn(`[${requestId}] Stripe webhook accepted WITHOUT signature verification (non-production only)`);
        } else {
          const sig = String(req.headers["stripe-signature"] || "");
          if (!verifyStripeSignature(raw, sig, secret)) {
            return sendJson(req, res, 401, { error: "Invalid Stripe signature" });
          }
        }
        const type = typeof json?.type === "string" ? json.type.slice(0, 128) : "unknown";
        console.log(`[${requestId}] Stripe webhook received: ${type}`);
        return sendJson(req, res, 200, { received: true });
      }
      if (route.startsWith("/api/") || route === "/health") {
        return sendJson(req, res, 405, { error: "Method not allowed" });
      }
      return sendJson(req, res, 404, { error: "Not found" });
    } catch (err) {
      if (err instanceof ValidationError)
        return sendJson(req, res, 400, { error: err.message });
      if (err instanceof HttpError)
        return sendJson(req, res, err.status, { error: err.message });
      console.error(`[${requestId}] Unhandled error:`, err instanceof Error ? err.message : "unknown");
      if (!res.headersSent)
        return sendJson(req, res, 500, { error: "Internal server error" });
      res.end();
    }
  });
  server.headersTimeout = 1e4;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 5000;
  server.maxRequestsPerSocket = 100;
  return server;
}
var server = createServer2();
if (process.argv[1] && import.meta.url === pathToFileURL3(process.argv[1]).href) {
  const port = envInt("PORT", 3000);
  server.listen(port, () => console.log(`[Sentinel B2B] Listening on port ${port} (NODE_ENV=${"development"})`));
  const shutdown = () => server.close(() => process.exit(0));
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

// api/index.ts
var server2 = createServer2();
function handler(req, res) {
  server2.emit("request", req, res);
}
export {
  handler as default
};

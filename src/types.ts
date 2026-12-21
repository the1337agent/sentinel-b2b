export type AlertSeverity = 'info' | 'warning' | 'critical' | 'resolved';

export interface SSLInfo {
  valid: boolean;
  issuer: string;
  subject: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  fingerprint?: string;
  protocol?: string;
}

export interface DomainExpiryInfo {
  domain: string;
  registrar?: string;
  expiresAt?: string;
  daysRemaining?: number;
  status?: string[];
  rdapAvailable: boolean;
}

export interface DNSInfo {
  resolves: boolean;
  aRecords: string[];
  cnameRecords: string[];
  mxRecords: string[];
  responseTimeMs: number;
}

export interface TargetCheckResult {
  targetId: string;
  domain: string;
  checkedAt: string;
  status: 'healthy' | 'warning' | 'critical' | 'error';
  ssl?: SSLInfo;
  domainExpiry?: DomainExpiryInfo;
  dns?: DNSInfo;
  issues: string[];
}

export interface MonitoredTarget {
  id: string;
  organizationId: string;
  domain: string;
  port?: number;
  alertThresholdDays: number[]; // e.g. [30, 14, 7, 3, 1]
  webhookUrl?: string;
  alertEmail?: string;
  slackWebhookUrl?: string;
  lastCheckedAt?: string;
  lastStatus?: 'healthy' | 'warning' | 'critical' | 'error';
  lastAlertSentAt?: string;
}

export interface AlertMessage {
  severity: AlertSeverity;
  domain: string;
  title: string;
  summary: string;
  details: string[];
  timestamp: string;
  recommendedAction: string;
}

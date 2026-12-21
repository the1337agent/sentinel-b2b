import type { AlertMessage, MonitoredTarget } from '../types.ts';
import { validateWebhookUrl } from '../security.ts';

async function postJson(url: string, payload: unknown): Promise<boolean> {
  let safe: string;
  try { safe = validateWebhookUrl(url); } catch { console.error('[AlertDispatcher] Blocked unsafe webhook URL'); return false; }
  try {
    const res = await fetch(safe, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload), signal: AbortSignal.timeout(5000), redirect: 'error' });
    return res.ok;
  } catch { console.error('[AlertDispatcher] Webhook delivery failed'); return false; }
}

export async function dispatchSlackAlert(
  slackWebhookUrl: string,
  alert: AlertMessage
): Promise<boolean> {
  const colorMap = {
    info: '#2eb886',
    warning: '#f2c744',
    critical: '#e01e5a',
    resolved: '#2eb886',
  };

  const payload = {
    attachments: [
      {
        color: colorMap[alert.severity] || '#333333',
        blocks: [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              text: `🚨 ${alert.title}`,
              emoji: true,
            },
          },
          {
            type: 'section',
            fields: [
              {
                type: 'mrkdwn',
                text: `*Domain:*\n\`${alert.domain}\``,
              },
              {
                type: 'mrkdwn',
                text: `*Severity:*\n*${alert.severity.toUpperCase()}*`,
              },
            ],
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Summary:*\n${alert.summary}`,
            },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Recommended Action:*\n${alert.recommendedAction}`,
            },
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `Sentinel B2B Autonomous Alert • ${new Date(alert.timestamp).toUTCString()}`,
              },
            ],
          },
        ],
      },
    ],
  };

  return postJson(slackWebhookUrl, payload);
}

export async function dispatchGenericWebhook(
  webhookUrl: string,
  alert: AlertMessage
): Promise<boolean> {
  return postJson(webhookUrl, { event: 'sentinel.alert', data: alert });
}

export async function dispatchAlert(
  target: MonitoredTarget,
  alert: AlertMessage
): Promise<void> {
  console.log(`[ALERT] [${alert.severity.toUpperCase()}] ${alert.domain} -> ${alert.title}`);

  const dispatches: Promise<any>[] = [];

  if (target.slackWebhookUrl) {
    dispatches.push(dispatchSlackAlert(target.slackWebhookUrl, alert));
  }

  if (target.webhookUrl) {
    dispatches.push(dispatchGenericWebhook(target.webhookUrl, alert));
  }

  await Promise.allSettled(dispatches);
}

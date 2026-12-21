import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import * as crypto from 'node:crypto';
import { checkTarget } from '../src/engine.ts';
import { verifyStripeSignature } from '../src/billing/stripe.ts';
import type { MonitoredTarget } from '../src/types.ts';

describe('Sentinel Engine Unit Tests', () => {
  it('should flag an invalid or unreachable domain as critical', async () => {
    const fakeTarget: MonitoredTarget = {
      id: 'test-invalid-domain',
      organizationId: 'org-test',
      domain: 'invalid.test',
      alertThresholdDays: [30, 14, 7, 3],
    };

    const result = await checkTarget(fakeTarget);

    assert.ok(result);
    assert.strictEqual(result.status, 'critical');
    assert.ok(result.issues.length > 0);
    assert.strictEqual(result.domain, 'invalid.test');
  });

  it('should verify legitimate Stripe webhook signatures', () => {
    const secret = 'whsec_test_secret_key_123';
    const payload = JSON.stringify({ type: 'checkout.session.completed', id: 'evt_test' });
    const now = Math.floor(Date.now() / 1000);
    const signature = crypto
      .createHmac('sha256', secret)
      .update(`${now}.${payload}`)
      .digest('hex');
    const header = `t=${now},v1=${signature}`;

    assert.strictEqual(verifyStripeSignature(payload, header, secret), true);
    assert.strictEqual(verifyStripeSignature(payload, header, 'wrong_secret'), false);
    assert.strictEqual(verifyStripeSignature(payload, 't=0,v1=bad_sig', secret), false);
  });
});

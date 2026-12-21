# Sentinel B2B — SSL / domain / DNS expiry monitoring (early access)

Checks SSL certificate expiry, domain registration expiry (RDAP), and DNS resolution
for public domains, with a free public scanner and email/webhook alerts.
Early access: the scanner and waitlist work today; paid monitoring is onboarded in
small batches. Contact: tyler@aipicksup.com

Pricing (planned): **Starter $49/mo** (50 domains), **Growth $99/mo** (250 domains).

Zero dependencies. Node ≥ 22.6 (uses `--experimental-strip-types`).

## Run locally

```bash
npm test     # 21 tests: security, server, checkers
npm start    # http://localhost:3000  (landing at /, health at /health)
npm run scan example.com
```

Local networks whose resolver returns 198.18.0.0/15 fake-IP answers (some proxies/VPNs)
will see scans blocked as non-public. For local dev only:
`SENTINEL_ALLOW_FAKE_IP_DNS=true npm start` (ignored when `NODE_ENV=production`).

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/` | Landing page: pricing, free scan form, early-access email capture |
| GET | `/health` | `{status:"ok"}` only |
| GET | `/robots.txt`, `/sitemap.xml` | Basics |
| POST | `/api/scan` | `{"domain":"example.com"}` — public domains only, rate-limited |
| POST | `/api/leads` | `{"email":"…","domain":"…"}` — append-only JSONL + optional webhook |
| POST | `/api/checkout` | `{"plan":"starter"\|"growth","email":"…"}` — Stripe Checkout session if configured, else honest `503` waitlist |
| POST | `/api/check` | Authenticated single-target check (`CHECK_API_KEY`); ports 443/8443 only |
| POST | `/api/webhooks/stripe` | Signature-verified; fails closed in production without secret |

## Security posture

- **SSRF:** strict domain validation (no IPs — including decimal/hex forms — no
  localhost/internal/reserved suffixes, no ports/credentials); domain must resolve
  entirely to public addresses (private/reserved/CGNAT/link-local/metadata ranges
  blocked, incl. IPv4-mapped IPv6); TLS connects to the validated IP with SNI pinned
  to the domain (anti DNS-rebinding); webhook/alert URLs must be https public hosts;
  `/api/check` does not accept caller-supplied webhook URLs.
- **Rate limiting:** per-IP fixed window (scan 10/min, leads 5/min, checkout 10/min,
  check 60/min; env-tunable). In-memory, per instance.
- **Input:** JSON only, 16 KB body cap (256 KB webhook), schema validation, honeypot on leads.
- **CORS:** same-origin by default; cross-origin only for `ALLOWED_ORIGINS` allowlist.
- **Headers:** CSP with per-request nonce, nosniff, frame-deny, referrer/permissions
  policy, HSTS in production.
- **Errors:** generic messages + `X-Request-Id`; internals logged server-side only.
- **Timeouts:** headers 10 s, request 30 s, scan 20 s, checker/upstream 3–10 s.
- **Stripe:** webhook signature verified (timing-safe, replay window); production
  without `STRIPE_WEBHOOK_SECRET` → 503. Checkout creates real sessions only when
  `STRIPE_SECRET_KEY` + plan price env are set; live keys refused unless
  `ALLOW_LIVE_STRIPE=true`. No fake success path.

## Environment variables

See `.env.example`. Exact set: `PORT`, `NODE_ENV`, `PUBLIC_BASE_URL`, `TRUST_PROXY`,
`ALLOWED_ORIGINS`, `CHECK_API_KEY` (required in prod for `/api/check`), `LEADS_FILE`,
`LEAD_WEBHOOK_URL`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_STARTER`,
`STRIPE_PRICE_GROWTH`, `ALLOW_LIVE_STRIPE`, `RATE_LIMIT_*_PER_MIN`.

## Deploy

### Render (free plan, recommended first)
1. Push this folder to a Git repo.
2. Render dashboard → New → Blueprint → select repo (`render.yaml` is picked up).
3. Set env vars when prompted: `PUBLIC_BASE_URL=https://<service>.onrender.com`,
   `LEAD_WEBHOOK_URL` (durable lead sink — free-tier disk is ephemeral), Stripe test
   vars when ready. `CHECK_API_KEY` is auto-generated; `TRUST_PROXY=true` is preset.
4. Verify `GET /health`, run a scan from `/`, submit a test lead, confirm webhook delivery.
Free tier spins down when idle (cold starts) — acceptable for early access, not for
paid monitoring SLAs.

### Vercel (experimental, unverified)
`vercel.json` + `api/index.ts` forward all routes to the same handler.
`vercel deploy`, then set the same env vars in project settings.
Caveats: lead file storage is ephemeral (must set `LEAD_WEBHOOK_URL`), rate limiting
is per-instance, scan duration capped by function timeout. Not yet verified live.

### Docker
```bash
docker build -t sentinel-b2b .
docker run -p 3000:3000 -e NODE_ENV=production -e CHECK_API_KEY=... \
  -v sentinel-data:/app/data sentinel-b2b
```
Runs as non-root `node`; healthcheck hits `/health` on `$PORT`.

### Stripe setup (when ready, test mode first)
1. Create two recurring prices ($49/mo Starter, $99/mo Growth) → `STRIPE_PRICE_*`.
2. Set `STRIPE_SECRET_KEY=sk_test_…`; test checkout end-to-end with test card 4242….
3. Add webhook endpoint `https://<host>/api/webhooks/stripe` → `STRIPE_WEBHOOK_SECRET`.
4. Only then swap in live keys **and** set `ALLOW_LIVE_STRIPE=true`.

## Known gaps (not built yet)

- No accounts, persistence, or scheduled monitoring loop in the deployed server
  (`src/engine.ts` checks targets on demand; no DB, no cron wiring, alert thresholds
  not yet honored per-target). Paid tiers cannot be fulfilled until this exists.
- Stripe webhook acknowledges events only — no provisioning/subscription state.
- Leads are a JSONL file (+ optional webhook); no CRM/dedup/unsubscribe handling.
- Rate limiting and lead storage are single-instance; multi-instance needs shared store.
- RDAP coverage varies by registry; some domains report expiry as unknown.
- DNS checker uses the host resolver; a domain whose A records are private is
  reported as failing rather than leaking internal addresses.

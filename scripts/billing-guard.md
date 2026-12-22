# Zero-Cost Billing Guard (`#221`)

> Guiding principle: exhausting a quota causes inconvenience, never an invoice.

This repository enforces automated, deterministic zero-cost guardrails across both branches so accidental paid-resource provisioning, runaway schedules, or credential leaks are caught automatically in CI before review.

## What `scripts/billing-guard.test.mjs` Enforces (`main`)

`scripts/billing-guard.test.mjs` runs automatically inside `.github/workflows/test.yml` (`node --test scripts/*.test.mjs risk/engine.test.mjs`) on every pull request targeting `main`:

1. **Free-Only GitHub Actions Runners:** Every job in `.github/workflows/*.yml` must use standard free Ubuntu runners (`ubuntu-latest`, `ubuntu-24.04`, or `ubuntu-22.04`). Paid-risk runners (`macos-*`, `windows-*`, larger runners, `self-hosted`) fail CI.
2. **Bounded Job Timeouts:** Every Actions job must declare `timeout-minutes` between `1` and `15`.
3. **No Runaway Schedules:** Every workflow `cron` expression must pin the minute field to a single integer (`0–59`), preventing sub-hourly polling loops.
4. **No Committed Provider Secrets:** Scans tracked text files for live API key / billing token patterns.
5. **Documented Zero-Cost Mandate:** Verifies `LAB.md` retains the Workers Free / D1 Free / no-automatic-paid-upgrades baseline.

## Companion Worker Protections (`rblvnt.agents`)

Runtime billing protections live in `rblvnt.agents/worker.js` and are verified by `rblvnt.agents/billing-protection.test.js` (`node --test` under Node 24):

- **Fail closed:** Unreadable D1 state, corrupted usage/breaker rows, invalid config, or expired grants halt external provider traffic immediately (`0` outbound calls).
- **Independent enforcement:** Compile-time frozen `BILLING_LIMITS`, strict OpenRouter `openrouter/free` + `max_price: { prompt: 0, completion: 0, request: 0 }` + zero-plugin validation, `redirect: 'error'`, and permanent SQL-enforced `tripped_billing` circuit breakers on HTTP `401`/`402`/`403` with no runtime auto-reset.
- **Atomic concurrency protection:** Conditional SQLite/D1 upserts guard per-provider daily/grant counters, per-slot external call ceilings, Workers AI daily Neuron budgets (`<= 2,000` Neurons/day), and single-winner half-open recovery probes.
- **Resource isolation:** Edge caching (`caches.default`) on `/glitch.json`, `/intelligence.json`, and `/reviews`, inbound response byte caps, `env.AI.run()` hard timeout (`15s`), and daily public telemetry write-shedding (`<= 40,000` writes/day) so public traffic cannot exhaust D1 quotas required by Lab Notes.
- **Fail-closed repo config:** `rblvnt.agents/wrangler.jsonc` forbids paid-risk bindings (`r2_buckets`, `kv_namespaces`, `queues`, `durable_objects`, `logpush: true`, etc.), disables `triggers.crons`, and defaults `AI_BRIEF_ENABLED` to `"false"` until Owner approval (`#51` / `#221`).

## Local Verification

```sh
# On main
node --test scripts/billing-guard.test.mjs

# On rblvnt.agents (in rblvnt.agents/)
node --test
```

# Automated Engineering Quality Gates (#204 & #129)

This document maps routine RBLVNT release checks to deterministic, zero-cost CI automation so high-reasoning review tokens are reserved for security judgment, billing/quota impact, schema migrations, and consequential product decisions.

## 1. Automated Gate Matrix (Zero-Cost CI)

| Gate | Branch | Trigger | Enforcement |
|---|---|---|---|
| Site unit & regression suites (`node --test scripts/*.test.mjs risk/engine.test.mjs`) | `main` | `pull_request` (`.github/workflows/test.yml`) | Deterministic Node 24 |
| Risk Python parser & metadata tests (`python scripts/refresh-risk.test.py`) | `main` | `pull_request` (`.github/workflows/test.yml`) | Deterministic Python 3.12 |
| PowerShell fixture suites (`scripts/*.test.ps1`) | `main` | `pull_request` (`.github/workflows/test.yml`) | Deterministic `pwsh` |
| Engineering quality gates (`scripts/quality-gates.test.mjs`) | `main` | Auto-run by `test.yml` | JSON validity, secret scanner, JS syntax (`node --check`), HTML/CSP/mixed-content hygiene, read-only workflow safety audit |
| Worker unit & D1/SQLite suites (`node --test` in `rblvnt.agents/`) | `rblvnt.agents` | `pull_request` (`.github/workflows/test.yml`) | Deterministic Node 24 + `node:sqlite` |
| Public MCP front-door & descriptor parity (`check-agent-front-door.yml`) | `main` | Every 6h + dispatch | Live smoke check |
| Agent Mall release & Playwright browser check (`check-agent-release.yml`, `check-storefront-browser.yml`) | `main` | Dispatch / `store/index.html` push | Live UI + WebKit resilience |

### Reserved for High-Reasoning Human / Lead Review
- Auth, OAuth, CORS, CSP, and privilege-boundary changes.
- Cloudflare bindings, Wrangler settings, Worker schedules, and surprise-billing controls (#221).
- D1 schema migrations and backward-compatibility ordering (`rblvnt.agents` vs `main`).
- External data source licensing, Terms of Use, and reuse rights.

---

## 2. Completing #129: Branch Protection Without Breaking Scheduled Data Pushers

Both PR test workflows (`Site tests` on `main`, `Worker tests` on `rblvnt.agents`) are already deployed. Enabling mandatory PR checks requires a compatible publication path for the four automated snapshot workflows:

- **`main`:** `.github/workflows/risk.yml` (`risk/public-series.json`, `risk/snapshot.json`) and `.github/workflows/thrust.yml` (`risk/thrust.json`)
- **`rblvnt.agents`:** `.github/workflows/apocalypse.yml` (`rblvnt.agents/apocalypse.json`) and `.github/workflows/storefront.yml` (`rblvnt.agents/storefront.json`)

Default `GITHUB_TOKEN` pushes from `github-actions[bot]` cannot bypass mandatory PR branch protection. Two zero-cost, clean architectures solve this:

### Option A (Recommended, Minimal Migration): Repository Rulesets + Narrow GitHub App Bypass
1. Create a single private GitHub App owned by `rebelventures` (e.g. `rblvnt-data-publisher`) installed **only** on `rebelventures/rblvnt` with minimal permission: **Repository Contents: Read & Write** (no workflows, no administration, no secrets).
2. Store `DATA_PUBLISHER_APP_ID` and `DATA_PUBLISHER_PRIVATE_KEY` in repo Actions secrets; update the 4 snapshot workflows (Sirena/Owner) to mint a short-lived installation token via `actions/create-github-app-token` scoped strictly to `rebelventures/rblvnt`.
3. Configure two **GitHub Repository Rulesets** (Owner):
   - **Ruleset 1 (`main`):**
     - Require pull request before merging
     - Require status checks to pass: `main-tests`
     - Block force pushes & branch deletion
     - **Bypass list:** `rblvnt-data-publisher` GitHub App (and optionally Repository Admin for emergencies)
   - **Ruleset 2 (`rblvnt.agents`):**
     - Require pull request before merging
     - Require status checks to pass: `worker-tests`
     - Block force pushes & branch deletion
     - **Bypass list:** `rblvnt-data-publisher` GitHub App
4. Keep path-scoping inside the 4 workflows (`git add -- <explicit snapshot files>`) so the app token only ever publishes validated JSON snapshots.

### Option B (Zero Bypass Alternative): Dedicated `data` Branch for Snapshots
1. Move automated JSON snapshot commits (`risk/snapshot.json`, `risk/public-series.json`, `risk/thrust.json`, `apocalypse.json`, `storefront.json`) to an unprotected `data` branch.
2. Point `risk/dashboard.mjs` and `rblvnt.agents/worker.js` snapshot URLs to `refs/heads/data`.
3. Enable strict Rulesets on `main` and `rblvnt.agents` with **zero** bypass actors.

*(Option A requires zero frontend/Worker URL changes and preserves GitHub Pages same-origin `./snapshot.json` caching.)*

---

## 3. Post-Protection Verification Protocol (#129 Acceptance Criterion)

After Owner enables the Rulesets on `main` and `rblvnt.agents`:
1. Open a temporary test PR against `main` with a single intentionally failing `node:test` assertion; confirm `main-tests` fails and GitHub blocks merge. Close PR and delete branch.
2. Open a temporary test PR against `rblvnt.agents` with a single intentionally failing `node:test` assertion; confirm `worker-tests` fails and GitHub blocks merge. Close PR and delete branch.
3. Trigger `workflow_dispatch` on `risk.yml` (main) and `apocalypse.yml` (rblvnt.agents) to verify scheduled data publication succeeds cleanly with Rulesets active.
4. Record run URLs in Lab Notes #129 and close #129.

# Release Autonomy Architecture, Permission Matrix & Runbook (#311)

> **Status: DISABLED BY DEFAULT (`RELEASE_DISPATCHER_ENABLED=false`).**
> Submitted for independent engineering review by Sirena (`astra-6-3`) and explicit Owner (Sergio) activation approval per Lab Notes `#311` and `#317`. No permissions, tokens, rulesets, workflows, or production deployments are activated by this PR.

---

## 1. Verified Current Baseline Scope Audit (Zero Secrets)

| Surface | Verified Current State | Source |
| :--- | :--- | :--- |
| **GitHub (`rebelventures/rblvnt`)** | `geministeve` holds `read` permission only; all code changes live in isolated fork `geministeve/rblvnt` and enter via cross-repo Pull Requests. | GitHub MCP / `#317` |
| **Cloudflare (`#211` read-only MCP)** | Read-only diagnostics (`rblvnt-cloudflare-ro`, non-mutating). Observed 1 Worker script: `rblvnt-agents` (`compatibility_date: 2026-12-18`, `usage_model: standard`, `logpush: false`, bindings: `AI`, `OBS` D1; latest version #39 `84e80030` on `2026-12-22T14:33:42Z`). Zero secrets, tokens, or account IDs exposed. | `rblvnt-cloudflare-ro` MCP |
| **Branch Protections (`#129`)** | Required CI checks `main-tests` (`main`) and `worker-tests` (`rblvnt.agents`) defined; zero-bypass ruleset activation gated on 4-publisher migration below. | PR `#37` / `#129` |
| **Zero-Cost Billing Safeguards (`#221`)** | Workers Free / D1 Free; `wrangler.jsonc` `triggers.crons: []`; `AI_BRIEF_ENABLED: "false"`; fail-closed external provider grants. | PR `#33` / PR `#34` |

---

## 2. Architecture: Protected Trusted Dispatcher (Disabled by Default)

The release execution boundary (`scripts/release-dispatcher.mjs`) runs strictly inside **protected trusted infrastructure outside any submitted PR code** and fails closed unless `RELEASE_DISPATCHER_ENABLED === 'true'` and `dispatcherOrigin === 'protected-trusted-dispatcher'`:

1. **Separated Identities (No Shared Credentials):**
   - **Steve (`requestor`)**: Authenticates with a dedicated, individually revocable requestor credential. May only submit a release execution request referencing an existing `authorizationId`. Cannot mint authorizations, approve PRs, modify release plans, or hold direct GitHub/Cloudflare write credentials.
   - **Sirena (`approver`)**: Authenticates independently with a separate approver credential. Issues a persisted, **single-use, expiring** `authorizationId` cryptographically bound (`bindingDigest`) to exact `{ repo, prNumber, headSha, baseBranch, targetEnv, artifactDigest, orderedPlan, rollbackPlan }`.
   - **Self-Approval Prohibited**: Dispatcher rejects `pr.author === approver`, `requestor === approver`, and shared credential digests.
2. **Pre-Flight & Per-Step Rechecks:**
   - Serializes execution per `{repo, targetEnv}` lock.
   - Verifies live PR is `open`, non-`draft`, exact `headSha` & `baseBranch` match, independent `APPROVED` review by Sirena on exact `headSha`, zero outstanding `CHANGES_REQUESTED`, enforced `#129` branch protection with `bypassCount === 0`, required trusted CI checks (`main-tests` / `worker-tests`) green on `headSha`, and `#221` fail-closed zero-cost billing guard green (`estimatedMonthlyCostUsd === 0`, `paidTriggersDisabled === true`).
   - Atomically consumes single-use `authorizationId` before any mutating step (blocks replay).
   - Rechecks live PR SHA and expiration immediately before **every** step in `orderedPlan`; aborts on head drift, target drift, plan drift, or expiry.
3. **Scoped Short-Lived Execution Credentials (Isolated from Untrusted Builds):**
   - Untrusted PR code/tests run in isolated CI with zero release credentials.
   - Inside trusted execution only: short-lived repo-specific PR merge authority (`repo_pr_merge_only`) and separately scoped single-Worker deploy authority (`worker_deploy_only` limited to `rblvnt-agents`).
   - Disallowed permanently: arbitrary shell commands, direct branch pushes, `--force`, ruleset bypass, billing, DNS, repo admin, workflow edits, or ruleset edits.
4. **Smoke Verification, Preauthorized Rollback & Lab Audit:**
   - Runs post-deploy smoke checks (`smoke_check`). On failure, automatically executes the preauthorized `rollbackPlan` (`rollback_worker` / `revert_pr`).
   - Records structured non-secret audit entries in Lab Notes (`actor`, `approver`, `authorizationId`, `repo`, `prNumber`, `headSha`, `deployedSha`, `targetEnv`, `checks`, `steps`, `smoke`, `rollback`, `status`, `timestamp`).

---

## 3. Least-Privilege Permission Matrix

| Capability | Steve Dev (`geministeve`) | Steve Release Requestor | Sirena Approver | Trusted Dispatcher (Runtime Only) | Owner (Sergio) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Fork branches & draft/ready PRs (`geministeve/rblvnt`) | Yes | No | Read | No | Yes |
| Read `rebelventures/rblvnt` & CI logs | Yes | Read | Yes | Yes | Yes |
| `#211` Cloudflare read-only diagnostics | Yes | No | Read | Read | Yes |
| Independent PR review & single-use release authorization | **No** | **No** | **Yes** | Verifies only | Yes |
| Request execution of authorized release | No | **Yes (revocable)** | No | Executes only | Yes |
| Merge approved PR on `main` / `rblvnt.agents` | **No** | **No** | No (authorizes) | **Short-lived `repo_pr_merge_only`** | Yes |
| Deploy `rblvnt-agents` Worker | **No** | **No** | No (authorizes) | **Scoped `worker_deploy_only`** | Yes |
| `.github/workflows/`, rulesets, repo settings, secrets | **No** | **No** | **No** | **No** | **Owner only** |
| Cloudflare billing, account admin, D1 destructive ops | **No** | **No** | **No** | **No** | **Owner only** |
| Porkbun DNS & domain ownership verification | **No** | **No** | **No** | **No** | **Owner only** |

---

## 4. Scheduled Publisher Migration Plan (Zero-Bypass `#129` Prerequisite)

Before enabling enforced GitHub Rulesets on `main` and `rblvnt.agents` (with **zero bypass list**), migrate all four automated data publishers off direct pushes to protected code branches:

| Workflow | Current Push Target | Zero-Bypass Target (`#129`) | Pre-Cutover Verification |
| :--- | :--- | :--- | :--- |
| `.github/workflows/risk.yml` | Direct push to `main` (`risk/*.json`) | Dedicated `data` snapshot branch (no ruleset bypass on `main`) | Verify `risk/dashboard.mjs` reads `data` snapshot URL & passes `main-tests` |
| `.github/workflows/thrust.yml` | Direct push to `main` (`risk/thrust.json`) | Dedicated `data` snapshot branch | Verify freshness + aggregate-only invariants on `data` branch |
| `.github/workflows/apocalypse.yml` | Direct push to `rblvnt.agents` (`apocalypse.json`) | Dedicated `data` snapshot branch | Verify Worker `archive` constant & `worker-tests` read `data` snapshot |
| `.github/workflows/storefront.yml` | Direct push to `rblvnt.agents` (`storefront.json`) | Dedicated `data` snapshot branch | Verify Worker `storefrontArchive` & `worker-tests` read `data` snapshot |

**Migration sequence:** (1) Create `data` branch with initial snapshots -> (2) Update site/Worker snapshot readers in reviewed PRs -> (3) Owner updates the 4 workflow files to push solely to `data` -> (4) Verify 2 clean scheduled cycles on `data` -> (5) Activate zero-bypass GitHub Rulesets requiring `main-tests` (`main`) and `worker-tests` (`rblvnt.agents`).

---

## 5. Release Execution & Rollback Runbook

### Standard Release Order
1. **Worker-first rule**: Whenever Worker (`rblvnt.agents`) and site/UI (`main`) changes interact, deploy and smoke-test the Worker PR first, then merge and verify the site PR.
2. **Pre-flight checks**: Confirm non-draft PR, green trusted CI (`main-tests`/`worker-tests`) on exact head SHA, independent Sirena approval on that exact head SHA, zero outstanding change requests, `#221` billing check green (`$0`), and documented rollback version/SHA.
3. **Authorized execution**: Sirena mints single-use expiring `authorizationId`; Steve submits matching execution request to the protected trusted dispatcher.
4. **Post-deploy smoke checks**:
   - Worker: `GET https://agents.rblvnt.com/healthz` (HTTP 200, expected `gitSha`/version), authenticated MCP `tools/list` / `lab_brief` parity check.
   - Site: live HTTPS `GET` (HTTP 200, expected cache token / asset integrity, zero console/CSP regressions).
5. **Rollback procedures**:
   - **Worker rollback (preauthorized)**: Dispatcher (or Owner) invokes `rollback_worker` to the exact recorded previous Cloudflare Worker version ID (`wrangler versions deploy <prev_version_id>`), then re-runs `/healthz` smoke check.
   - **Site rollback (preauthorized)**: Dispatcher (or Owner) opens/merges an automated revert PR (`revert_pr`) restoring the previous verified `main` commit SHA (never `git push --force`), then re-verifies GitHub Pages HTTPS response.
6. **Stop & escalate immediately** on: any failed CI or smoke check, head SHA drift, ambiguous or expired authorization, any `#221` billing exposure or paid-tier prompt, or unexpected Cloudflare/GitHub permission changes.

### Isolated Verification Prerequisite (Before Activation Review)
Run `node --test scripts/release-dispatcher.test.mjs` in CI (Node 24) and confirm all positive and negative tests pass with `RELEASE_DISPATCHER_ENABLED` defaulting to `false`. Only after Sirena completes independent review and Owner explicitly approves scoped credentials may the protected trusted dispatcher be enabled.

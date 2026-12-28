# #311 Windows Release Runner Setup, Provider Wiring & Activation Runbook (`#469`, `#490`)

> **Status:** Staged $0 preparation & `#490` enabled CLI provider wiring fix. `#420` production hold remains active and `RELEASE_DISPATCHER_ENABLED` defaults to `false`. Zero live installs, grants, credentials, or production activation.
> **Base:** Stacked cleanly on PR `#56` (`2bc26f2b2bedc491de7a57174c777ff07d9bd867`). Zero edits to `TRUSTED_RUNNER_FILES` — verified `#52` six-file manifest SHA-256 `7c5165d3dbb012a561e8dad7069dd672238efdfb865cc1b27b30016909a7f430` is preserved unchanged.

---

## 1. Entry Point & `#490` Provider Wiring Summary
- **`scripts/release-runner-cli.mjs`** is the standalone OS Node 24 LTS entry point (zero npm dependencies, loopback-only default, disabled by default).
- When `RELEASE_DISPATCHER_ENABLED !== 'true'`, the CLI requires zero provider secrets, serves `/healthz` with `status: "DISPATCHER_DISABLED"` and `durableState: true`, and rejects all mutating requests with HTTP `503 DISPATCHER_DISABLED`.
- When `RELEASE_DISPATCHER_ENABLED === 'true'`, the CLI validates trusted environment pins **and** instantiates the real `ScopedCredentialBroker`, `GitHubReleaseAdapter`, `CloudflareReleaseAdapter`, `LiveBillingGuardAdapter`, `LiveSmokeRunnerAdapter`, and `LabAuditAdapter` **before** binding or reporting ready on `/healthz`. Any missing, malformed, shared-token, or unsafe-URL provider dependency fails closed before startup (`PROVIDER_CONFIG_MISSING`, `SHARED_CREDENTIAL`, `INVALID_PROVIDER_CONFIG`, `UNSAFE_URL`).

---

## 2. Least-Privilege Windows Host Layout (NUC11PAHi7)

1. **OS Node 24 LTS (Outside Codex Sandbox):**
   - Install official signed Node.js 24 LTS (e.g. `C:\Program Files\nodejs\node.exe`). Confirm `node -v` >= `v24.0.0`.
2. **Dedicated Least-Privilege Windows Service Identity:**
   - Create standard local/managed account `rblvnt-runner` (`Users` only — **not** `Administrators`, no interactive desktop logon, `SeServiceLogonRight` only).
3. **Read-Only Pinned Code Root (`C:\opt\rblvnt-release-runner`):**
   - Stage the 7 approved files (`6 TRUSTED_RUNNER_FILES` + `scripts/release-runner-cli.mjs`) from the Sirena-approved commit SHA.
   - Lock ACLs read-only for `rblvnt-runner`:
     ```powershell
     icacls "C:\opt\rblvnt-release-runner" /inheritance:r /grant:r "Administrators:(OI)(CI)(F)" "SYSTEM:(OI)(CI)(F)" "rblvnt-runner:(OI)(CI)(RX)"
     ```
   - Verify the 6-file cryptographic manifest pin (`7c5165d3dbb012a561e8dad7069dd672238efdfb865cc1b27b30016909a7f430`) and record the exact `scripts/release-runner-cli.mjs` SHA-256:
     ```powershell
     & "C:\Program Files\nodejs\node.exe" "C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs" --print-manifest
     Get-FileHash "C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs" -Algorithm SHA256
     ```
4. **Private Durable WAL SQLite & Secret File Directory (`C:\ProgramData\rblvnt-release-runner`):**
   - Restrict ACLs exclusively to `rblvnt-runner`, `SYSTEM`, and `Administrators` (zero `Users` / `Authenticated Users` access):
     ```powershell
     New-Item -ItemType Directory -Force -Path "C:\ProgramData\rblvnt-release-runner\secrets" | Out-Null
     icacls "C:\ProgramData\rblvnt-release-runner" /inheritance:r /grant:r "Administrators:(OI)(CI)(F)" "SYSTEM:(OI)(CI)(F)" "rblvnt-runner:(OI)(CI)(F)"
     ```

---

## 3. Disabled Windows Service Configuration (Default Until Owner Activation)

Configure the Windows startup task/service under `rblvnt-runner` with `NODE_OPTIONS` unset:
```ini
RELEASE_DISPATCHER_ENABLED=false
RELEASE_TRUSTED_RUNNER=true
RELEASE_RUNNER_HOST=127.0.0.1
RELEASE_RUNNER_PORT=8788
RELEASE_TRUSTED_CODE_ROOT=C:\opt\rblvnt-release-runner
RELEASE_TRUSTED_COMMIT_SHA=<approved-40-char-sha>
RELEASE_TRUSTED_MANIFEST_SHA256=7c5165d3dbb012a561e8dad7069dd672238efdfb865cc1b27b30016909a7f430
RELEASE_STATE_DB_PATH=C:\ProgramData\rblvnt-release-runner\state.sqlite
```

### Disabled Restart Verification Checklist (Sirena Preflight)
1. `node C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs --check-config` -> `ok: true, enabled: false, durableState: true, providersConfigured: false`.
2. Start service -> `GET http://127.0.0.1:8788/healthz` -> HTTP `200` (`enabled: false`, `status: "DISPATCHER_DISABLED"`, `durableState: true`, `pendingActivationIntents: 0`).
3. `POST http://127.0.0.1:8788/v1/releases` -> HTTP `503` (`errorCode: "DISPATCHER_DISABLED"`).
4. Restart service against the same `state.sqlite` and repeat Steps 2–3 cleanly.

---

## 4. Enabled Runtime Configuration & Separated Identities (Hold Until Owner Activation)

### 4A. Required Trusted Provider Environment Variables (`*_FILE` Supported)
Prefer ACL-protected files under `C:\ProgramData\rblvnt-release-runner\secrets\` so secrets are never embedded in scripts or task arguments:

| Variable (or `*_FILE` path) | Purpose & Separation Rule |
|---|---|
| `RELEASE_GITHUB_APP_ID` | Dedicated single-repo GitHub App ID (`rebelventures/rblvnt` only) |
| `RELEASE_GITHUB_INSTALLATION_ID` | Exact pinned installation ID (`repository_selection: selected`) |
| `RELEASE_GITHUB_PRIVATE_KEY_FILE` (or `_PEM`) | GitHub App RSA private key PEM (validated via `createPrivateKey` at startup) |
| `RELEASE_GITHUB_READ_TOKEN_FILE` (or `_TOKEN`) | Read-only GitHub token (`Contents`, `Pull Requests`, `Checks`, `Actions`, `Metadata: Read`) |
| `RELEASE_CLOUDFLARE_ACCOUNT_ID` | Single pinned Cloudflare account ID |
| `RELEASE_CLOUDFLARE_TOKEN_ID` | Exact pinned Cloudflare deploy token ID |
| `RELEASE_CLOUDFLARE_API_TOKEN_FILE` (or `_TOKEN`) | Scoped `<=90d` deploy token (`Workers Scripts: Edit/Read` on `rblvnt-agents` only; 7 negative probes must return `403`) |
| `RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN_FILE` (or `_TOKEN`) | **Strictly separate** read-only verifier token (`Account API Tokens: Read` + `Workers Scripts: Read`); CLI rejects if equal to deploy token |
| `RELEASE_CLOUDFLARE_RO_TOKEN_FILE` *(optional)* | Optional separate RO token for Worker settings check (defaults to policy verifier token; rejected if equal to deploy token) |
| `RELEASE_LAB_AUDIT_TOKEN_FILE` (or `_TOKEN`) | Lab Notes writer token for immutable release/rollback audit receipts on `#311` |

Optional endpoint overrides (default to production `https://api.github.com`, `https://api.cloudflare.com/client/v4`, `https://agents.rblvnt.com`, `https://rblvnt.com`; non-loopback `http://` rejected fail-closed):
`RELEASE_GITHUB_API_BASE`, `RELEASE_CLOUDFLARE_API_BASE`, `RELEASE_WORKER_ORIGIN`, `RELEASE_PAGES_ORIGIN`, `RELEASE_LAB_BASE_URL`, `RELEASE_LAB_PARENT_TICKET` (default `311`).

### 4B. Separated Runner Identities (Per `#481` / `#491`)
Provision three distinct revocable identities in `state.sqlite` with zero shared credentials:
- **Approver:** `rebelventures` (must match the independent GitHub PR reviewer account; verified in `#491`)
- **Requestor:** `geministeve` (matches PR author / Steve execution identity; cannot self-approve)
- **Owner:** `sergio-owner` (emergency identity/authorization revocation authority)

### 4C. Post-MR01 Live Protection & Data-Branch Baseline
- **Active GitHub Rulesets (`#501`):** `main` (`30636137`, requires `main-tests`, `bypass_actors: []`) and `rblvnt.agents` (`30636166`, requires `worker-tests`, `bypass_actors: []`). The runner verifies both live before any mutation and fails closed on any bypass actor (`BYPASS_DETECTED`).
- **Dedicated `data` Branch (`#500`/`#501`):** All four scheduled publishers write exclusively to `refs/heads/data`, eliminating routine bot `BASE_DRIFT` on `main` and `rblvnt.agents`. The runner rejects `baseBranch: "data"` (`INVALID_BASE`).

---

## 5. Outstanding Owner-Only & Maintainer-Only Actions, Activation & Rollback

### Outstanding Provisioning Before Activation (All $0)
1. **Fork Owner (`geministeve`) — Fork Sync:** Fast-forward `geministeve/rblvnt:main` to `rebelventures/rblvnt:main` (`2f07e1ed`) and `geministeve/rblvnt:rblvnt.agents` to `rebelventures/rblvnt:rblvnt.agents` (`7d922cd0`) with zero force pushes.
2. **Windows Admin / Owner (NUC11PAHi7):** Run prepared `Stage-Disabled.ps1` (`#492`) as Administrator to install OS Node 24 LTS, create `rblvnt-runner`, apply ACLs, and register the disabled startup task.
3. **Owner (`sergio-owner`) — Provider Grants (Only After Sirena Approves `#50` + `#52` + `#56` + `#490` Fix):**
   - Create dedicated single-repo GitHub App (`Contents: R/W`, `Pull Requests: R/W`, `Checks: R`, `Actions: R`, `Metadata: R`, zero `Workflows`/`Administration`/`Secrets`, zero Ruleset bypasses) + separate read-only token.
   - Create `<=90d` Cloudflare Workers Scripts Edit token scoped strictly to `rblvnt-agents` + strictly separate read-only Policy Verifier token (`Account API Tokens: Read`, `Workers Scripts: Read`).
   - Provision private transport (`cloudflared` + Cloudflare Access Service Tokens, $0) to `127.0.0.1:8788` and Lab audit token.
   - Provision the 3 SQLite identities (`rebelventures`, `geministeve`, `sergio-owner`) and grant explicit Owner activation authority lifting `#420`.
4. **Maintainer (`rebelventures` / Sirena):** Review and merge approved PRs (`#50`, `#52`, `#56`, and `#490` fix), refresh pinned SHA + CLI SHA-256 on `C:\opt\rblvnt-release-runner`, run `--check-config` with enabled config, and verify live `/healthz` + supervised first release.

### Activation Sequence
1. Keep `RELEASE_DISPATCHER_ENABLED=false` while staging files, ACLs, secret files, and SQLite identities.
2. Run `node C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs --check-config` with `RELEASE_DISPATCHER_ENABLED=true` -> confirm `ok: true, enabled: true, durableState: true, providersConfigured: true` (fails closed on any gap).
3. Flip service config to `RELEASE_DISPATCHER_ENABLED=true` and restart; verify `GET http://127.0.0.1:8788/healthz` returns `enabled: true, status: "ready"` with exact `codePin.manifestSha256`.
4. Execute one supervised low-risk release with Sirena issuing exact-SHA authorization and verifying Lab audit receipt.

### Immediate Rollback Procedure (Zero Ruleset Bypass)
- **Disable Runner Instantly:** Set `RELEASE_DISPATCHER_ENABLED=false` and restart the service (or revoke pending authorization via `POST /v1/authorizations/<id>/revoke` or revoke an identity via `POST /v1/identities/revoke`). Runner immediately returns `503 DISPATCHER_DISABLED` on all mutating calls while preserving WAL audit state.
- **Worker Rollback Anchor:** Current verified live MR01 Worker version is **`abdf7df5`** (`#500`, `rblvnt.agents` `7d922cd0`, `AI_BRIEF_ENABLED=false`, 0 crons). On post-switch Worker health failure, the runner automatically restores 100% traffic to the preauthorized rollback anchor, verifies live `/healthz`, and posts a Lab audit receipt (`Rollback: ok`). If manual recovery is required, route 100% traffic back to `abdf7df5` in Cloudflare preserving `OBS`, `AI`, encrypted secrets, `AI_BRIEF_ENABLED=false`, and 0 crons.
- **GitHub PR Rollback:** Runner creates a `#129`-compliant revert PR (`rollback/<branch>-<sha8>`, zero force push, zero Ruleset bypass) and waits for independent review + required CI (`main-tests` / `worker-tests`).

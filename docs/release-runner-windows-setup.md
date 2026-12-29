# #311 Windows Release Runner Setup, Provider Wiring & Activation Runbook (`#469`, `#490`, `#549`, `#561`, `#562`)

> **Status:** Staged $0 preparation, `#490` enabled CLI provider wiring fix, `#549` independent zero-bypass Ruleset verification, `#561` separate GitHub Reader App short-lived token renewal integration, and `#562`/`#564` Cloudflare Account-Owned token + verified individual-Worker policy binding hardening. `#420` production hold remains active and `RELEASE_DISPATCHER_ENABLED` defaults to `false`. Zero live production activation.
> **Code Pin:** After Sirena approves and merges `#561` + `#562`, refresh the staged 7 files (`6 TRUSTED_RUNNER_FILES` + `scripts/release-runner-cli.mjs`) on NUKie and record the updated 6-file `RELEASE_TRUSTED_MANIFEST_SHA256` from `--print-manifest` (superseding the prior `#63` hash `543cf44dc2f0e92f063f24268bd2138eaaf2dd9bc6a4820995dc010d57437606`).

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
   - Compute and pin the 6-file cryptographic manifest SHA-256 for the Sirena-approved commit SHA and record the exact `scripts/release-runner-cli.mjs` SHA-256:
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
RELEASE_TRUSTED_MANIFEST_SHA256=<64-char-sha256-from---print-manifest>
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
| `RELEASE_GITHUB_APP_ID` | Dedicated single-repo Merge/Runner GitHub App ID (`6434820` on `rebelventures/rblvnt` only; `Contents: R/W`, `Pull Requests: R/W`, `Checks: R`, `Metadata: R`; **omit `Actions`**, `Workflows`, `Administration`, `Secrets`) |
| `RELEASE_GITHUB_INSTALLATION_ID` | Exact pinned Merge/Runner installation ID (`198588985`, `repository_selection: selected`) |
| `RELEASE_GITHUB_PRIVATE_KEY_FILE` | Protected Merge/Runner GitHub App RSA private key PEM file path (**key file input only**; inline `RELEASE_GITHUB_PRIVATE_KEY_PEM` is prohibited; validated via `createPrivateKey` at startup) |
| `RELEASE_GITHUB_READER_APP_ID` | Strictly separate single-repo **RBLVNT Release Reader** App ID (`6434857` on `rebelventures/rblvnt` only; exact `#555` read-only permissions: **`Actions`**, `Checks`, `Contents`, `Metadata`, `Pull Requests: Read`; zero write or `Administration` grants). `Actions: Read` belongs **only** on this separate Reader App, never on the Merge/Runner App (`#549`/`#561`). |
| `RELEASE_GITHUB_READER_INSTALLATION_ID` | Exact pinned Reader installation ID (`198590164`, strictly distinct from Runner installation `198588985`, `repository_selection: selected`) |
| `RELEASE_GITHUB_READER_PRIVATE_KEY_FILE` | Protected Reader App RSA private key PEM file path (**key file input only**; strictly distinct keypair from Runner key; inline `*_PEM` and static `RELEASE_GITHUB_READ_TOKEN(_FILE)` are prohibited). In-memory `GitHubReaderTokenProvider` verifies live installation, exact `#555` permissions, single-repo scope, and expiry; refreshes before reads at `T-5 min` with single-flight coalescing; fails closed without stale or merge-token fallback; and revokes superseded & shutdown tokens. |
| `RELEASE_CLOUDFLARE_ACCOUNT_ID` | Single pinned Cloudflare account ID |
| `RELEASE_CLOUDFLARE_TOKEN_ID` | Exact pinned Cloudflare Account-Owned API deploy token ID (verified exclusively via `GET /accounts/{accountId}/tokens/verify`; user tokens rejected, zero fallback) |
| `RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID` | Exact 32-hex provider permission group ID for `Individual Workers Editor` independently verified at runtime against live `GET /accounts/{accountId}/tokens/permission_groups` (`name === "Individual Workers Editor"` and verified individual-Worker scope `com.cloudflare.edge.worker.script`); legacy broad IDs (`Workers Scripts Write`, `Workers Admin`, `Workers Editor`, `Individual Workers Admin`) and unknown provider scopes stay blocked fail-closed (`#562`/`#564`) |
| `RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY` | Exact verified individual-Worker resource key nested under `com.cloudflare.api.account.<accountId>` bound strictly to existing `rblvnt-agents` (`com.cloudflare.edge.worker.script.rblvnt-agents`, or `com.cloudflare.edge.worker.script.<live-worker-id>` independently cross-checked against canonical live `GET /accounts/{accountId}/workers/workers/rblvnt-agents`); account-wide (`com.cloudflare.api.account.<id>:*`), product-wide, wildcard, flat, wrong-target (`unrelated`), and unknown-schema (`com.cloudflare.unknown.*`) keys are rejected fail-closed even if pin and policy agree (`#562`/`#564`/`#582`) |
| `RELEASE_CLOUDFLARE_API_TOKEN_FILE` (or `_TOKEN`) | Account-owned `<=90d` deploy token (`Individual Workers Editor` on existing `rblvnt-agents` only; 7 negative probes must return `403`) |
| `RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN_FILE` (or `_TOKEN`) | **Strictly separate** read-only verifier token (`Account API Tokens: Read` + read-only Worker settings visibility); CLI rejects if equal to deploy token |
| `RELEASE_CLOUDFLARE_RO_TOKEN_FILE` *(optional)* | Optional separate RO token for Worker settings check (defaults to policy verifier token; rejected if equal to deploy token) |
| `RELEASE_LAB_AUDIT_TOKEN_FILE` (or `_TOKEN`) | Dedicated Lab Notes `commenter` token for immutable `kind: "comment"` release/rollback audit receipts under `#311` |

Optional endpoint overrides (default to production `https://api.github.com`, `https://api.cloudflare.com/client/v4`, `https://agents.rblvnt.com`, `https://rblvnt.com`; non-loopback `http://` rejected fail-closed):
`RELEASE_GITHUB_API_BASE`, `RELEASE_CLOUDFLARE_API_BASE`, `RELEASE_WORKER_ORIGIN`, `RELEASE_PAGES_ORIGIN`, `RELEASE_LAB_BASE_URL`, `RELEASE_LAB_PARENT_TICKET` (default `311`).

### 4B. Separated Runner Identities (Per `#481` / `#491`)
Provision three distinct revocable identities in `state.sqlite` with zero shared credentials:
- **Approver:** `rebelventures` (must match the independent GitHub PR reviewer account; verified in `#491`)
- **Requestor:** `geministeve` (matches PR author / Steve execution identity; cannot self-approve)
- **Owner:** `sergio-owner` (emergency identity/authorization revocation authority)

### 4C. Post-MR01 Live Protection, `#549` Independent Bypass Verification & Data-Branch Baseline
- **Active GitHub Rulesets (`#501`, `#549`):** `main` (`30636137`, requires `main-tests`, strict, integration `15368`, `bypass_actors: []`) and `rblvnt.agents` (`30636166`, requires `worker-tests`, strict, integration `15368`, `bypass_actors: []`).
- **Restricted `bypass_actors` Visibility (`#549`):** GitHub restricts `bypass_actors` visibility on `GET /repos/{owner}/{repo}/rulesets/{id}` to ruleset writers, so the least-privilege runner read token cannot observe `bypass_actors` directly (and MUST NOT be granted GitHub `Administration` / ruleset-write permissions). The runner preserves fail-closed defaults (`bypassCount: 1` whenever `bypass_actors` is omitted or non-empty). When `bypass_actors` is redacted on live active rulesets, the independent authorized reviewer outside the runner (Sirena, using her existing `approver` identity and external GitHub connector) submits short-lived (`<= 5 min`, no snapshot fallback), single-use zero-bypass verification evidence via signed `POST /v1/ruleset-verifications` bound to:
  - exact `repo` and `branch`,
  - exact live `rulesetVersions` (`id`, `enforcement: "active"`, `updatedAt`, `rulesDigest`),
  - exact `prNumber`, `headSha`, `baseSha`, and `integrationSha`,
  - exact `attemptId` and `phase` (`preflight`, `deploy_worker`, `merge_pr`, `verify_pages`, and `revert_pr` for rollback PR merges),
  - unique `evidenceNonce`, `enforced: true`, `bypassCount: 0`, and `bypassActors: []`.
  Any absent, stale/expired, replayed, changed-ruleset-version, mismatched, self-verified, revoked-verifier, or non-empty evidence is rejected fail-closed before any mutation.
- **Dedicated `data` Branch (`#500`/`#501`):** All four scheduled publishers write exclusively to `refs/heads/data`, eliminating routine bot `BASE_DRIFT` on `main` and `rblvnt.agents`. The runner rejects `baseBranch: "data"` (`INVALID_BASE`).

---

## 5. Outstanding Owner-Only & Maintainer-Only Actions, Activation & Rollback

### Outstanding Provisioning Before Activation (All $0)
1. **Completed Prerequisites (`#545`, `#548`):**
   - Fork branches (`geministeve/rblvnt:main` and `rblvnt.agents`) are synced cleanly via SteveSync 2 with zero force pushes.
   - NUC11PAHi7 disabled Windows staging passed 2/2 restarts under dedicated `rblvnt-runner` (`SeBatchLogonRight`, loopback only, durable SQLite, writes rejected `503`); task remains stopped and disabled.
2. **Owner (`sergio-owner`) — Provider Grants (Only After Sirena Approves `#561` & `#562` Fixes):**
   - **GitHub Apps (Already Registered & Imported on NUKie per `#554`/`#555`/`#559`/`#561`):**
     - Dedicated single-repo Merge/Runner GitHub App (`6434820` / installation `198588985`) with **strictly** `Contents: R/W`, `Pull Requests: R/W`, `Checks: R`, `Metadata: R` (**omit `Actions`**, zero `Workflows`/`Administration`/`Secrets`, zero Ruleset bypasses) — matching `REQUIRED_GH_MERGE_PERMISSIONS` in `scripts/release-credentials.mjs`.
     - Strictly separate single-repo Read-Only Reader GitHub App (`6434857` / installation `198590164`) with **strictly** `Actions`, `Checks`, `Contents`, `Metadata`, `Pull Requests: Read` (zero write or `Administration` permissions) — matching `REQUIRED_GH_READER_PERMISSIONS` (`#555`/`#561`), supplied via protected key file `RELEASE_GITHUB_READER_PRIVATE_KEY_FILE` only (no static startup read token).
   - Create `<=90d` **Account-Owned** Cloudflare API token (`Individual Workers Editor` on existing `rblvnt-agents` only, verified exclusively via `GET /accounts/{accountId}/tokens/verify`, never user tokens) + strictly separate read-only Policy Verifier token (`Account API Tokens: Read` + read-only Worker settings visibility). **Remaining live-account provider evidence (`#562`/`#564`):** Cloudflare's static public OpenAPI spec/docs do not publish the live account's 32-hex `Individual Workers Editor` permission group UUID or the exact live `scopes` / `Specified Workers` resource key returned for `rblvnt-agents`; before enabling the runner, inspect live `GET /accounts/{accountId}/tokens/permission_groups` and the Cloudflare Account API Token Review **JSON Payload** / `GET /accounts/{accountId}/tokens/{tokenId}` output to pin `RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID` and `RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY` (if live Cloudflare returns a different individual-Worker scope prefix than `com.cloudflare.edge.worker.script`, the broker intentionally stays fail-closed with `UNVERIFIED_CREDENTIAL_POLICY` until that live provider schema is verified).
   - Provision private transport (`cloudflared` + Cloudflare Access Service Tokens, $0) to `127.0.0.1:8788` and dedicated Lab Notes `commenter` audit token (posts `kind: "comment"` receipts under `#311`).
   - Provision the 3 SQLite identities (`rebelventures`, `geministeve`, `sergio-owner`) and grant explicit Owner activation authority lifting `#420`.
3. **Maintainer (`rebelventures` / Sirena):** Review and merge approved `#561` (and `#562`) PRs, refresh the 7 staged files + updated 6-file `RELEASE_TRUSTED_MANIFEST_SHA256` (`--print-manifest`) + CLI SHA-256 on `C:\opt\rblvnt-release-runner`, run `--check-config` with enabled config, verify live `/healthz`, and execute the first supervised release using live independent zero-bypass ruleset verification (`POST /v1/ruleset-verifications`).

### Activation Sequence
1. Keep `RELEASE_DISPATCHER_ENABLED=false` while staging files, ACLs, secret files, and SQLite identities.
2. Run `node C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs --check-config` with `RELEASE_DISPATCHER_ENABLED=true` -> confirm `ok: true, enabled: true, durableState: true, providersConfigured: true` (fails closed on any gap).
3. Flip service config to `RELEASE_DISPATCHER_ENABLED=true` and restart; verify `GET http://127.0.0.1:8788/healthz` returns `enabled: true, status: "ready"` with exact `codePin.manifestSha256`.
4. Execute one supervised low-risk release with Sirena issuing exact-SHA authorization and verifying Lab audit receipt.

### Immediate Rollback Procedure (Zero Ruleset Bypass)
- **Disable Runner Instantly:** Set `RELEASE_DISPATCHER_ENABLED=false` and restart the service (or revoke pending authorization via `POST /v1/authorizations/<id>/revoke` or revoke an identity via `POST /v1/identities/revoke`). Runner immediately returns `503 DISPATCHER_DISABLED` on all mutating calls while preserving WAL audit state.
- **Worker Rollback Anchor:** Current verified live MR01 Worker version is **`abdf7df5`** (`#500`, `rblvnt.agents` `7d922cd0`, `AI_BRIEF_ENABLED=false`, 0 crons). On post-switch Worker health failure, the runner automatically restores 100% traffic to the preauthorized rollback anchor, verifies live `/healthz`, and posts a Lab audit receipt (`Rollback: ok`). If manual recovery is required, route 100% traffic back to `abdf7df5` in Cloudflare preserving `OBS`, `AI`, encrypted secrets, `AI_BRIEF_ENABLED=false`, and 0 crons.
- **GitHub PR Rollback:** Runner creates a `#129`-compliant revert PR (`rollback/<branch>-<sha8>`, zero force push, zero Ruleset bypass) and waits for independent review + required CI (`main-tests` / `worker-tests`).

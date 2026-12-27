# #311 Windows Disabled Release Runner Launch Readiness (`#469`)

> **Status:** Staged disabled launcher & Windows provisioning guide only. `#420` production hold remains active. Zero live installs, grants, credentials, or activation.
> **Base:** Stacked cleanly on PR `#52` (`33bd479e94f1bf4fd0ea0a5a987e9d1432287853`). Zero edits to `TRUSTED_RUNNER_FILES` — verified `#52` manifest SHA-256 `7c5165d3dbb012a561e8dad7069dd672238efdfb865cc1b27b30016909a7f430` is preserved unchanged.

---

## 1. Entry Point Confirmation
- PR `#52` exported `createReleaseRunnerServer` in `scripts/release-runner.mjs` as a library module without a standalone CLI entry point.
- This change supplies the minimal runnable entry point **`scripts/release-runner-cli.mjs`** (OS Node 24 LTS, zero npm dependencies, loopback-only default, disabled by default).

---

## 2. Least-Privilege Windows Host Layout (NUC11PAHi7)

1. **OS Node 24 LTS (Outside Codex Sandbox):**
   - Install official Node.js 24 LTS (e.g. `C:\Program Files\nodejs\node.exe`). Confirm `node -v` >= `v24.0.0`.
2. **Dedicated Least-Privilege Windows Service Identity:**
   - Create a dedicated standard local account or managed service account (e.g., `rblvnt-runner`, member of `Users` only — **not** `Administrators`, no interactive desktop logon, `SeServiceLogonRight` only).
3. **Read-Only Pinned Code Root (`C:\opt\rblvnt-release-runner`):**
   - Check out the Sirena-approved commit SHA combining `#50` + `#52` + this launcher.
   - Lock ACLs read-only for the service identity:
     ```powershell
     icacls "C:\opt\rblvnt-release-runner" /inheritance:r /grant:r "Administrators:(OI)(CI)(F)" "SYSTEM:(OI)(CI)(F)" "rblvnt-runner:(OI)(CI)(RX)"
     ```
   - Verify cryptographic manifest pin matches Sirena's preflight (`7c5165d3dbb012a561e8dad7069dd672238efdfb865cc1b27b30016909a7f430`):
     ```powershell
     & "C:\Program Files\nodejs\node.exe" "C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs" --print-manifest
     ```
4. **Private Durable WAL SQLite State Directory (`C:\ProgramData\rblvnt-release-runner`):**
   - Restrict ACLs exclusively to `rblvnt-runner`, `SYSTEM`, and `Administrators` (no `Users` or `Authenticated Users` read access):
     ```powershell
     New-Item -ItemType Directory -Force -Path "C:\ProgramData\rblvnt-release-runner" | Out-Null
     icacls "C:\ProgramData\rblvnt-release-runner" /inheritance:r /grant:r "Administrators:(OI)(CI)(F)" "SYSTEM:(OI)(CI)(F)" "rblvnt-runner:(OI)(CI)(F)"
     ```

---

## 3. Disabled Windows Service Configuration (`RELEASE_DISPATCHER_ENABLED=false`)

Configure the Windows service (via Windows Service wrapper / NSSM or Task Scheduler on-startup under `rblvnt-runner`) with:
- **Executable:** `C:\Program Files\nodejs\node.exe`
- **Arguments:** `C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs`
- **Working Directory:** `C:\opt\rblvnt-release-runner`
- **Environment (Disabled Default):**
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
- Ensure `NODE_OPTIONS` is **unset**.

---

## 4. Disabled Restart Verification Checklist (For Sirena Preflight)
1. Validate config without starting:
   `node C:\opt\rblvnt-release-runner\scripts\release-runner-cli.mjs --check-config`
2. Start service -> `GET http://127.0.0.1:8788/healthz` returns HTTP `200` with `ok: true`, `enabled: false`, `status: "DISPATCHER_DISABLED"`, `durableState: true`, `pendingActivationIntents: 0`.
3. Send `POST http://127.0.0.1:8788/v1/releases` -> returns HTTP `503` with `errorCode: "DISPATCHER_DISABLED"`.
4. Restart service against the **same** `state.sqlite` -> repeat Steps 2 & 3 -> confirm identical disabled health, WAL persistence, and HTTP `503` rejection with zero errors.
5. Keep `RELEASE_DISPATCHER_ENABLED=false` until Sirena completes private authenticated connectivity, separate owner/approver/requestor provisioning, scoped GitHub/Cloudflare credential verification, and Owner grants separate activation authority.

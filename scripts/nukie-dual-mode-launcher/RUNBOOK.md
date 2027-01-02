# Dual-Mode Launcher Runbook — Existing `\RBLVNT-Disabled-Runner` Reuse (MR02 / #311)

## 1. Architecture & Independent Timeout / Crash Containment
- **Zero new scheduled tasks, zero password resets, zero `SYSTEM` bootstrap, zero ACL mutations.**
- Reuses existing `\RBLVNT-Disabled-Runner` (`rblvnt-runner`, `S4U`/`Limited`, Node 24, `MultipleInstances=IgnoreNew`, `Triggers=0`).
- Dual-mode launcher `scripts/nukie-dual-mode-launcher/disabled.cjs` (SHA-256 `f37823af4a7919f281627dabf9099ff3ca5ac9936bc2649c7d68151998e2711c`, pinned to merged PR `#73` `b0888649b222d474969bf567a8311ea16284f3de` / Manifest6 `f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce`) calls `scripts/release-runner-cli.mjs`'s exported `startReleaseRunnerCli()` and `shutdown()` **directly in-process** (zero child `spawn()`).
- Preserves the original PR `#69` disabled-only fallback launcher untouched at `scripts/nukie-pr68-reconcile/disabled.cjs` (SHA-256 `ab80e36760c5ce0e53c7224f062c1e95d663e15c1a9284abfe0aa3ca71f55737`).
- **Independent Timeout & Crash Containment (accounting for existing task `ExecutionTimeLimit=PT0S`):**
  1. **Zero orphaned children:** HTTP listener, SQLite handles, and in-memory tokens live in the single `node.exe` process managed by Task Scheduler.
  2. **Disabled by default after any failure, crash, or restart:** `release-window.json` is atomically burned in `state.sqlite` (`BEGIN IMMEDIATE`) and unlinked **before** `startReleaseRunnerCli()` runs.
  3. **Independent OS-thread watchdog (`node:worker_threads`):** Armed and confirmed `'armed'` before enabled startup. Fires at `hardDeadlineMs <= processStartMs + 840s`, writes `shutdown-receipt.json` (`INDEPENDENT_WATCHDOG_ABORT`), flushes stderr via `fs.writeSync(2, ...)`, and terminates the process via `process.kill(process.pid, 'SIGKILL')` even if the main event loop blocks completely.
  4. **Fail-closed Owner backstop:** Separately verifies successful activation + clean shutdown receipt AND all post-window cleanup invariants; a failed startup followed by successful cleanup ALWAYS reports operational failure (`exit 1`).

---

## 2. Clean-Checkout Verification & Local Provider Config Schema

### Clean-Checkout Test Command (Windows OS Node 24 LTS, Isolated Synthetic Fixtures)
Run from the root of a clean repository checkout while production loopback port `127.0.0.1:8788` is closed:

```powershell
& "C:\Program Files\RBLVNT-Node24\node.exe" --test tests/nukie-dual-mode-launcher/disabled.test.mjs
```

Or with `node` v24 on `PATH`:

```powershell
node --test tests/nukie-dual-mode-launcher/disabled.test.mjs
```

All 14 tests run strictly against temporary isolated directories, synthetic RSA/HMAC keys, synthetic provider IDs, and loopback mocks, and assert `127.0.0.1:8788` is closed (`ECONNREFUSED`) before and after execution.

### Non-Secret Provider Configuration Schema (`scripts/nukie-dual-mode-launcher/provider-config.example.json`)
The committed `provider-config.example.json` (SHA-256 `78d3319fe228ecea95c502ef474512c0447e2a00358f52e7d536b74eb65f3727`) is intentionally blank (`""` for every field) and fails closed (`PROVIDER_CONFIG_MISSING`) if used directly. Before installation on the runner host, the Owner creates a local non-repo JSON copy outside the checkout containing the verified non-secret provider identifiers for that host:

| Key | Expected Format | Notes |
|---|---|---|
| `githubAppId` | Numeric string (`^[0-9]{1,20}$`) | Dedicated single-repo Runner GitHub App ID |
| `githubInstallationId` | Numeric string (`^[0-9]{1,20}$`) | Distinct Runner App installation ID |
| `githubReaderAppId` | Numeric string (`^[0-9]{1,20}$`) | Strictly separate Read-Only Reader GitHub App ID |
| `githubReaderInstallationId` | Numeric string (`^[0-9]{1,20}$`) | Strictly separate Reader App installation ID |
| `cloudflareAccountId` | 32-hex string (`^[a-f0-9]{32}$`) | Target Cloudflare account ID (kept local on host; never committed) |
| `cloudflareWorkerEditorPermissionGroupId` | 32-hex string (`^[a-f0-9]{32}$`) | Verified `Individual Workers Editor` permission group ID |
| `cloudflareWorkerResourceKey` | `com.cloudflare.edge.worker.script.<worker-id-or-name>` | Verified single-Worker resource key bound to `rblvnt-agents` |

Existing protected secret and token-ID files under `C:\opt\rblvnt-release-runner\github-keys\`, `cf-deploy\`, `cf-verifier\`, and `C:\ProgramData\rblvnt-release-runner\secrets\` are reused as-is without re-issuing credentials or modifying ACLs.

---

## 3. Rebuild / One-Time Installation Procedure (Run From Clean Repo Checkout Root)

Run elevated from the root of a clean checkout (`$repoRoot = (Get-Location).Path`) after independent review approval. Verifies SHA-256 of every repo artifact (including both changed PR `#73` scripts `release-dispatcher.mjs` and `release-adapters.mjs`, plus `disabled.cjs`, `Reconcile-NUKie-PR68.ps1`, and `Verify-NUKie-Disabled.ps1`) before use, stages the local non-secret `provider-config.json` into `C:\opt\rblvnt-release-runner\provider-config.json` preserving existing protected ACLs (zero `icacls` or `Set-Acl` mutations), atomically reconciles `release-dispatcher.mjs`, `release-adapters.mjs`, and `disabled.cjs` via `Reconcile-NUKie-PR68.ps1 -SourceScriptsDir` with per-file backup/ACL verification/`--print-manifest`/`--check-config`/automatic rollback (leaving `\RBLVNT-Disabled-Runner` untouched & disabled), and runs `Verify-NUKie-Disabled.ps1` with **both** mandatory S4U drill authorization parameters (verifying all 7 `.mjs` pins, Manifest6, `--print-manifest`, `--check-config`, protected ACLs, durable `state.sqlite`, 2 disabled S4U cycles, and closed `127.0.0.1:8788`) and explicit `$LASTEXITCODE` checks:

```powershell
# INSTALL_BLOCK_START
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot      = (Get-Location).Path
$scriptsSrc    = Join-Path $repoRoot 'scripts'
$dispatcherSrc = Join-Path $repoRoot 'scripts\release-dispatcher.mjs'
$adaptersSrc   = Join-Path $repoRoot 'scripts\release-adapters.mjs'
$launcherSrc   = Join-Path $repoRoot 'scripts\nukie-dual-mode-launcher\disabled.cjs'
$exampleCfg    = Join-Path $repoRoot 'scripts\nukie-dual-mode-launcher\provider-config.example.json'
$reconcilePs1  = Join-Path $repoRoot 'scripts\nukie-pr68-reconcile\Reconcile-NUKie-PR68.ps1'
$verifyPs1     = Join-Path $repoRoot 'scripts\nukie-pr68-reconcile\Verify-NUKie-Disabled.ps1'

$expectedHashes = [ordered]@{
    $dispatcherSrc = '67fdad5f2548a8f80c691b0c6affffba464beffaaeb9a9bfe2dc58c432289fb7'
    $adaptersSrc   = '9cd23d75fa999f263caad40620aa259336751302c10011cb47d8a86f07877319'
    $launcherSrc   = 'f37823af4a7919f281627dabf9099ff3ca5ac9936bc2649c7d68151998e2711c'
    $exampleCfg    = '78d3319fe228ecea95c502ef474512c0447e2a00358f52e7d536b74eb65f3727'
    $reconcilePs1  = 'ee6ef1afd378818c2604cf342f64ca78dbabdb757e74d03d93b8e1414b136369'
    $verifyPs1     = '5cfa70b9cb1a6ddf4f06d62ba57c2f494fe3c6d7ea1419ec645be0fb3938cde0'
}
foreach ($file in $expectedHashes.Keys) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing pinned repo artifact: $file" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $file -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($actual -ne $expectedHashes[$file]) { throw "SHA-256 mismatch for $file (expected $($expectedHashes[$file]), got $actual)" }
}

# Step 1: Stage non-secret provider-config.json from local host-only file (preserves C:\opt\rblvnt-release-runner ACLs)
$codeRoot     = 'C:\opt\rblvnt-release-runner'
$providerDst  = Join-Path $codeRoot 'provider-config.json'
$providerTmp  = Join-Path $codeRoot 'provider-config.json.tmp'
$localCfgPath = (Read-Host -Prompt 'Enter local host-only populated provider-config.json path (outside repo)').Trim()
if ([string]::IsNullOrWhiteSpace($localCfgPath) -or -not (Test-Path -LiteralPath $localCfgPath -PathType Leaf)) {
    throw "Local populated provider-config.json missing: $localCfgPath"
}
$exampleObj = Get-Content -LiteralPath $exampleCfg -Raw -Encoding UTF8 | ConvertFrom-Json
$requiredKeys = @($exampleObj.PSObject.Properties.Name | Sort-Object)
$cfgObj = Get-Content -LiteralPath $localCfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
$actualKeys = @($cfgObj.PSObject.Properties.Name | Sort-Object)
if (($requiredKeys -join ',') -cne ($actualKeys -join ',')) {
    throw "provider-config.json key mismatch (expected: $($requiredKeys -join ', '))"
}
$ghAppId     = ([string]$cfgObj.githubAppId).Trim()
$ghInstId    = ([string]$cfgObj.githubInstallationId).Trim()
$ghReadAppId = ([string]$cfgObj.githubReaderAppId).Trim()
$ghReadInst  = ([string]$cfgObj.githubReaderInstallationId).Trim()
$cfAccountId = ([string]$cfgObj.cloudflareAccountId).Trim().ToLowerInvariant()
$cfPermGroup = ([string]$cfgObj.cloudflareWorkerEditorPermissionGroupId).Trim().ToLowerInvariant()
$cfWorkerKey = ([string]$cfgObj.cloudflareWorkerResourceKey).Trim()

foreach ($numVal in @($ghAppId, $ghInstId, $ghReadAppId, $ghReadInst)) {
    if ($numVal -notmatch '^[0-9]{1,20}$') { throw 'Invalid numeric GitHub App or Installation ID in provider-config.json' }
}
if ($ghAppId -eq $ghReadAppId -or $ghInstId -eq $ghReadInst) {
    throw 'Runner and Reader GitHub App/Installation IDs must be strictly distinct'
}
if ($cfAccountId -notmatch '^[a-f0-9]{32}$') { throw 'Invalid cloudflareAccountId: expected 32 lowercase hex characters.' }
if ($cfPermGroup -notmatch '^[a-f0-9]{32}$') { throw 'Invalid cloudflareWorkerEditorPermissionGroupId: expected 32 lowercase hex characters.' }
if ($cfWorkerKey -notmatch '^com\.cloudflare\.edge\.worker\.script\.[a-z0-9._-]+$') {
    throw 'Invalid cloudflareWorkerResourceKey format.'
}

$rootAcl = Get-Acl -LiteralPath $codeRoot
if (-not $rootAcl.AreAccessRulesProtected) {
    throw "Refusing provider-config.json staging: $codeRoot ACL inheritance is not protected."
}
$finalCfg = [ordered]@{
    githubAppId                             = $ghAppId
    githubInstallationId                    = $ghInstId
    githubReaderAppId                       = $ghReadAppId
    githubReaderInstallationId              = $ghReadInst
    cloudflareAccountId                     = $cfAccountId
    cloudflareWorkerEditorPermissionGroupId = $cfPermGroup
    cloudflareWorkerResourceKey             = $cfWorkerKey
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    [System.IO.File]::WriteAllText($providerTmp, (($finalCfg | ConvertTo-Json -Depth 4) + "`n"), $utf8NoBom)
    if ([System.IO.File]::Exists($providerDst)) {
        [System.IO.File]::Replace($providerTmp, $providerDst, [NullString]::Value)
    } else {
        [System.IO.File]::Move($providerTmp, $providerDst)
    }
} finally {
    if ([System.IO.File]::Exists($providerTmp)) { Remove-Item -LiteralPath $providerTmp -Force }
}
$runnerSid = (New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME\rblvnt-runner")).Translate([System.Security.Principal.SecurityIdentifier]).Value.ToUpperInvariant()
$approvedSids = @('S-1-5-32-544', 'S-1-5-18', $runnerSid)
$reqReadBits = [int]([Security.AccessControl.FileSystemRights]::ReadData -bor [Security.AccessControl.FileSystemRights]::ReadAttributes -bor [Security.AccessControl.FileSystemRights]::ReadExtendedAttributes -bor [Security.AccessControl.FileSystemRights]::ReadPermissions)
$prohibMutBits = [int]([Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership)
$cfgAcl = Get-Acl -LiteralPath $providerDst
$runnerAllowBits = 0
foreach ($ace in $cfgAcl.Access) {
    $aceSid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value.ToUpperInvariant()
    if ($approvedSids -notcontains $aceSid) { throw "Unapproved ACL principal '$($ace.IdentityReference.Value)' on $providerDst" }
    if ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { throw "Conflicting Deny ACE on $providerDst" }
    if ($aceSid -ceq $runnerSid) {
        $bits = [int]$ace.FileSystemRights
        if (($bits -band $prohibMutBits) -ne 0) { throw "Security violation: rblvnt-runner has prohibited mutation rights on $providerDst" }
        $runnerAllowBits = $runnerAllowBits -bor $bits
    }
}
if (($runnerAllowBits -band $reqReadBits) -ne $reqReadBits) {
    throw "ACL violation: rblvnt-runner lacks complete Read permissions on $providerDst"
}

$approvedLauncherSha = $expectedHashes[$launcherSrc]

# Step 2: Atomic reconciliation of both changed PR #73 .mjs scripts + disabled.cjs with backup, ACL verification, --print-manifest/--check-config & automatic rollback on failure
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $reconcilePs1 `
    -SourceLauncherPath $launcherSrc `
    -SourceScriptsDir $scriptsSrc `
    -ExpectedLauncherSha256 $approvedLauncherSha
if ($LASTEXITCODE -ne 0) { throw "Reconcile-NUKie-PR68.ps1 failed (exit $LASTEXITCODE); review automatic rollback output before proceeding." }

# Step 3: Disabled-by-default two-cycle S4U verification (requires BOTH mandatory S4U drill authorization parameters)
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $verifyPs1 `
    -ExpectedLauncherSha256 $approvedLauncherSha `
    -RunS4uDrill `
    -AuthorizeS4uDrill 'AUTHORIZED-DISABLED-S4U-DRILL'
if ($LASTEXITCODE -ne 0) { throw "Verify-NUKie-Disabled.ps1 failed (exit $LASTEXITCODE); restore prior launcher with Rollback-NUKie-PR68.ps1." }

Write-Output 'DUAL_MODE_LAUNCHER_INSTALL_AND_DISABLED_S4U_VERIFIED'
# INSTALL_BLOCK_END
```

---

## 4. Operating Procedure — Recurring Owner Release-Window Command

### Authorization Prerequisites (Required Before Running)
1. **Explicit Owner release-window authorization** for the target release.
2. **Short-lived (`<= 15 min`), single-use signed window ticket** placed at `C:\ProgramData\rblvnt-release-runner\staging\release-window.json`, signed by an active `approver` or `owner` identity in `state.sqlite`, pinned to PR `#73` (`b0888649b222d474969bf567a8311ea16284f3de` / `f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce`) and port `8788`.
3. **Independent per-release authorization:** Approver submits signed `POST /v1/authorizations` + fresh zero-bypass `POST /v1/ruleset-verifications` during the active window; a window ticket NEVER authorizes any PR or deploy on its own.

### Fail-Closed Activation, Health, Shutdown & Cleanup Command
Independently verifies (A) restricted `rblvnt-runner` SID + `S4U`/`Limited` task identity, (B) scheduled-task `Running` execution, (C) consumption of the intended `windowId` ticket, (D) healthy enabled loopback `/healthz` (`HTTP 200`, `ok=true`, `enabled=true`, `status=ready`, `durableState=true`, pinned PR `#73` `codePin`), (E) matching clean `shutdown-receipt.json`, AND (F) all fail-closed cleanup invariants (`State=Disabled`, `Settings.Enabled=$false`, ticket absent, `127.0.0.1:8788` `ConnectionRefused`). **A failed startup followed by successful cleanup ALWAYS exits non-zero and reports `ACTIVATION_FAILURE`.**

```powershell
# OWNER_WINDOW_BLOCK_START
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ticketSrc   = 'C:\ProgramData\rblvnt-release-runner\staging\release-window.json'
$ticketDst   = 'C:\ProgramData\rblvnt-release-runner\release-window.json'
$receiptPath = 'C:\ProgramData\rblvnt-release-runner\shutdown-receipt.json'
$taskName    = 'RBLVNT-Disabled-Runner'
$expectedCommit   = 'b0888649b222d474969bf567a8311ea16284f3de'
$expectedManifest = 'f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce'

function Resolve-PrincipalSid {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Identity)
    $id = if ($null -ne $Identity) { $Identity.Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($id)) { throw 'principal identity is empty' }
    if ($id -match '^S-1-[0-9-]+$') {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier($id)
        $nt = $sidObj.Translate([System.Security.Principal.NTAccount])
        $rt = $nt.Translate([System.Security.Principal.SecurityIdentifier])
        if ($rt.Value -cne $sidObj.Value) { throw "SID round-trip mismatch for $id" }
        return $sidObj.Value.ToUpperInvariant()
    }
    $ntIn = New-Object System.Security.Principal.NTAccount($id)
    return $ntIn.Translate([System.Security.Principal.SecurityIdentifier]).Value.ToUpperInvariant()
}

$expectedWindowId = $null
$identityVerified = $false
$taskObservedRunning = $false
$ticketConsumed = $false
$healthVerified = $false
$shutdownReceiptVerified = $false
$lastHealthFailure = 'no_healthz_response'
$runError = $null
$activationErrors = New-Object System.Collections.ArrayList
$cleanupErrors = New-Object System.Collections.ArrayList

try {
    if (-not (Test-Path -LiteralPath $ticketSrc -PathType Leaf)) { throw "Signed window ticket missing: $ticketSrc" }
    $ticketObj = Get-Content -LiteralPath $ticketSrc -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $ticketObj.PSObject.Properties['windowId'] -or [string]$ticketObj.windowId -notmatch '^[A-Za-z0-9._:-]{4,96}$') {
        throw 'Signed window ticket missing valid windowId'
    }
    $expectedWindowId = [string]$ticketObj.windowId
    if ($null -eq $ticketObj.PSObject.Properties['role'] -or (@('approver', 'owner') -notcontains [string]$ticketObj.role)) {
        throw "Signed window ticket has disallowed role: $($ticketObj.role)"
    }

    # Pre-start restricted identity verification (exact rblvnt-runner SID, S4U, Limited)
    $preTask = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
    $expectedRunnerSid = Resolve-PrincipalSid -Identity "$env:COMPUTERNAME\rblvnt-runner"
    $actualPrincipalSid = Resolve-PrincipalSid -Identity ([string]$preTask.Principal.UserId)
    if ($actualPrincipalSid -cne $expectedRunnerSid) {
        [void]$activationErrors.Add("identity_sid_mismatch: expected $expectedRunnerSid, got $actualPrincipalSid")
    }
    if ([string]$preTask.Principal.LogonType -ne 'S4U') {
        [void]$activationErrors.Add("identity_logontype_mismatch: expected S4U, got $($preTask.Principal.LogonType)")
    }
    if ([string]$preTask.Principal.RunLevel -ne 'Limited') {
        [void]$activationErrors.Add("identity_runlevel_mismatch: expected Limited, got $($preTask.Principal.RunLevel)")
    }
    if ($activationErrors.Count -gt 0) { throw 'Scheduled task identity verification failed before startup' }
    $identityVerified = $true

    if ([System.IO.File]::Exists($receiptPath)) { Remove-Item -LiteralPath $receiptPath -Force -ErrorAction Stop }
    Copy-Item -LiteralPath $ticketSrc -Destination $ticketDst -Force -ErrorAction Stop
    Enable-ScheduledTask -TaskName $taskName -ErrorAction Stop | Out-Null
    Start-ScheduledTask -TaskName $taskName -ErrorAction Stop

    # Positive activation verification loop (task Running + ticket consumed + live enabled /healthz)
    $startupDeadline = [datetime]::UtcNow.AddSeconds(20)
    while ([datetime]::UtcNow -lt $startupDeadline) {
        Start-Sleep -Milliseconds 500
        $cur = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        if ([string]$cur.State -eq 'Running') {
            $taskObservedRunning = $true
        } elseif ($taskObservedRunning) {
            [void]$activationErrors.Add("premature_task_exit: task exited (State=$($cur.State)) before enabled /healthz verified")
            break
        }
        if (-not [System.IO.File]::Exists($ticketDst)) { $ticketConsumed = $true }

        if ($taskObservedRunning) {
            try {
                $resp = Invoke-WebRequest -Uri 'http://127.0.0.1:8788/healthz' -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
                if ([int]$resp.StatusCode -ne 200) {
                    $lastHealthFailure = "unexpected HTTP status $($resp.StatusCode)"
                } else {
                    $hz = $resp.Content | ConvertFrom-Json
                    $hzOk = ($null -ne $hz.PSObject.Properties['ok']) -and ($hz.ok -eq $true)
                    $hzEn = ($null -ne $hz.PSObject.Properties['enabled']) -and ($hz.enabled -eq $true)
                    $hzSt = if ($null -ne $hz.PSObject.Properties['status']) { [string]$hz.status } else { '' }
                    $hzDur = ($null -ne $hz.PSObject.Properties['durableState']) -and ($hz.durableState -eq $true)
                    $hzPin = if ($null -ne $hz.PSObject.Properties['codePin']) { $hz.codePin } else { $null }
                    $hzCom = if ($null -ne $hzPin -and $null -ne $hzPin.PSObject.Properties['commitSha']) { [string]$hzPin.commitSha } else { '' }
                    $hzMan = if ($null -ne $hzPin -and $null -ne $hzPin.PSObject.Properties['manifestSha256']) { [string]$hzPin.manifestSha256 } else { '' }
                    if ($hzOk -and $hzEn -and $hzSt -eq 'ready' -and $hzDur -and $hzCom -eq $expectedCommit -and $hzMan -eq $expectedManifest) {
                        $healthVerified = $true
                        if (-not [System.IO.File]::Exists($ticketDst)) { $ticketConsumed = $true }
                        if ($ticketConsumed) { break }
                    } else {
                        $lastHealthFailure = "unexpected /healthz payload (ok=$hzOk, enabled=$hzEn, status=$hzSt, durableState=$hzDur, commitMatch=$($hzCom -eq $expectedCommit), manifestMatch=$($hzMan -eq $expectedManifest))"
                        if (-not $hzEn) { break }
                    }
                }
            } catch {
                $lastHealthFailure = $_.Exception.Message
            }
        }
    }

    if (-not $taskObservedRunning) { [void]$activationErrors.Add('task_never_observed_running: scheduled task never reached Running state') }
    if (-not $ticketConsumed)      { [void]$activationErrors.Add("ticket_not_consumed: $ticketDst was not consumed by launcher") }
    if (-not $healthVerified)      { [void]$activationErrors.Add("healthz_verification_failed: $lastHealthFailure") }
    if ($activationErrors.Count -gt 0) {
        throw "Release-window activation verification failed ($($activationErrors.Count) failure(s))"
    }

    Write-Output "RELEASE_WINDOW_ACTIVATED_CONFIRMED windowId=$expectedWindowId"

    # Wait up to 15 minutes for bounded window auto-shutdown
    $deadline = [datetime]::UtcNow.AddMinutes(15)
    while ([datetime]::UtcNow -lt $deadline) {
        Start-Sleep -Seconds 3
        $cur = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        if ([string]$cur.State -ne 'Running') { break }
    }
} catch {
    $runError = $_.Exception.Message
} finally {
    # Attempt ALL cleanup operations independently (never suppress errors; never abort remaining cleanup on an earlier error)
    try {
        $preStop = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        if ([string]$preStop.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction Stop
        }
    } catch { [void]$cleanupErrors.Add("stop_task_failed: $($_.Exception.Message)") }

    try {
        Disable-ScheduledTask -TaskName $taskName -ErrorAction Stop | Out-Null
    } catch { [void]$cleanupErrors.Add("disable_task_failed: $($_.Exception.Message)") }

    try {
        if ([System.IO.File]::Exists($ticketDst)) {
            Remove-Item -LiteralPath $ticketDst -Force -ErrorAction Stop
        }
    } catch { [void]$cleanupErrors.Add("remove_ticket_failed: $($_.Exception.Message)") }

    # Independently verify EVERY required post-window cleanup invariant
    try {
        $postTask = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
        if ([string]$postTask.State -ne 'Disabled') {
            [void]$cleanupErrors.Add("verify_task_state_failed: expected Disabled, got $($postTask.State)")
        }
        if ($postTask.Settings.Enabled -ne $false) {
            [void]$cleanupErrors.Add("verify_task_settings_enabled_failed: expected Settings.Enabled=False, got $($postTask.Settings.Enabled)")
        }
    } catch { [void]$cleanupErrors.Add("verify_task_lookup_failed: $($_.Exception.Message)") }

    try {
        if ([System.IO.File]::Exists($ticketDst)) {
            [void]$cleanupErrors.Add("verify_ticket_absent_failed: $ticketDst still exists")
        }
    } catch { [void]$cleanupErrors.Add("verify_ticket_check_failed: $($_.Exception.Message)") }

    try {
        $c = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $c.BeginConnect('127.0.0.1', 8788, $null, $null)
            if (-not $ar.AsyncWaitHandle.WaitOne(3500, $false)) {
                [void]$cleanupErrors.Add('verify_port_closed_failed: 127.0.0.1:8788 probe timed out')
            } else {
                try {
                    $c.EndConnect($ar)
                    [void]$cleanupErrors.Add('verify_port_closed_failed: 127.0.0.1:8788 accepted connection (STILL OPEN)')
                } catch [System.Net.Sockets.SocketException] {
                    if ($_.Exception.SocketErrorCode -ne [System.Net.Sockets.SocketError]::ConnectionRefused) {
                        [void]$cleanupErrors.Add("verify_port_closed_failed: unexpected SocketError $($_.Exception.SocketErrorCode)")
                    }
                }
            }
        } finally { $c.Dispose() }
    } catch { [void]$cleanupErrors.Add("verify_port_check_exception: $($_.Exception.Message)") }

    # Independently verify clean shutdown receipt for the intended windowId
    if ($activationErrors.Count -eq 0 -and $null -eq $runError) {
        try {
            if (-not [System.IO.File]::Exists($receiptPath)) {
                [void]$activationErrors.Add("shutdown_receipt_missing: $receiptPath not written")
            } else {
                $rec = Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 | ConvertFrom-Json
                $recWid = if ($null -ne $rec.PSObject.Properties['windowId']) { [string]$rec.windowId } else { '' }
                $recOk  = ($null -ne $rec.PSObject.Properties['ok']) -and ($rec.ok -eq $true)
                $recPc  = ($null -ne $rec.PSObject.Properties['portClosed']) -and ($rec.portClosed -eq $true)
                $recDis = ($null -ne $rec.PSObject.Properties['returnedToDisabledDefault']) -and ($rec.returnedToDisabledDefault -eq $true)
                if ($recWid -ceq $expectedWindowId -and $recOk -and $recPc -and $recDis) {
                    $shutdownReceiptVerified = $true
                } else {
                    [void]$activationErrors.Add("shutdown_receipt_invalid: windowId=$recWid (expected $expectedWindowId), ok=$recOk, portClosed=$recPc, returnedToDisabledDefault=$recDis")
                }
            }
        } catch {
            [void]$activationErrors.Add("shutdown_receipt_parse_failed: $($_.Exception.Message)")
        }
    }

    $cleanupPass = ($cleanupErrors.Count -eq 0)
    $activationPass = ($identityVerified -and $taskObservedRunning -and $ticketConsumed -and $healthVerified -and $shutdownReceiptVerified -and $activationErrors.Count -eq 0 -and $null -eq $runError)
    Write-Output "CLEANUP_STATUS=$(if ($cleanupPass) { 'PASS' } else { 'FAIL' })"
    Write-Output "ACTIVATION_STATUS=$(if ($activationPass) { 'PASS' } else { 'FAIL' })"

    if (-not $activationPass -or -not $cleanupPass) {
        if ($null -ne $runError) { Write-Error "RUN_ERROR: $runError" -ErrorAction Continue }
        foreach ($ae in $activationErrors) { Write-Error "ACTIVATION_FAILURE: $ae" -ErrorAction Continue }
        foreach ($ce in $cleanupErrors) { Write-Error "CLEANUP_FAILURE: $ce" -ErrorAction Continue }
        Write-Error 'RECOVERY: Inspect task state (Get-ScheduledTask RBLVNT-Disabled-Runner), verify shutdown-receipt.json, ensure task is stopped/disabled, release-window.json is absent, and 127.0.0.1:8788 refuses connections before any retry.' -ErrorAction Continue
        throw "FAIL_CLOSED: operational failure (activationPass=$activationPass, cleanupPass=$cleanupPass, activationFailures=$($activationErrors.Count), cleanupFailures=$($cleanupErrors.Count))"
    }
    Write-Output "WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED windowId=$expectedWindowId"
}
# OWNER_WINDOW_BLOCK_END
```

---

## 5. Rollback Procedures

### Option A — Restore Prior Launcher & Staged Scripts Backup (`Rollback-NUKie-PR68.ps1`)
From the clean checkout root, verify `scripts/nukie-pr68-reconcile/Rollback-NUKie-PR68.ps1` SHA-256 (`6be5082bd4a77bd3b37139589223bdbf4a0e0343722a6cbdf8c58d004c3e37dc`) and run it against the backup directory created by `Reconcile-NUKie-PR68.ps1`, verifying `$LASTEXITCODE -eq 0`. This restores BOTH the prior `disabled.cjs` AND the prior `release-dispatcher.mjs` and `release-adapters.mjs` files (verifying backup SHA-256s and RX ACLs) without modifying `\RBLVNT-Disabled-Runner` (`State=Disabled`).

### Option B — Direct Fallback to Untouched PR `#69` Disabled-Only Launcher
`scripts/nukie-pr68-reconcile/disabled.cjs` (SHA-256 `ab80e36760c5ce0e53c7224f062c1e95d663e15c1a9284abfe0aa3ca71f55737`) remains untouched as the original PR `#69` disabled-only fallback (pinned to PR `#68` `1ef66ec6`). If reverting to it after a PR `#73` upgrade, first restore the prior PR `#68` `.mjs` scripts via Option A (`Rollback-NUKie-PR68.ps1`), then confirm `C:\ProgramData\rblvnt-release-runner\release-window.json` is absent, `\RBLVNT-Disabled-Runner` is `Disabled`, and `127.0.0.1:8788` returns `ConnectionRefused` (or verify with the PR `#68` revision of `Reconcile-NUKie-PR68.ps1` / `Verify-NUKie-Disabled.ps1`).

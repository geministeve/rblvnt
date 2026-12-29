<#
.SYNOPSIS
Reproducible NUKie disabled-mode verification script (MR02 / #311 / PR #68).

.DESCRIPTION
Default mode is strictly read-only and NEVER modifies scheduled task state:
1. Requires a valid, independently approved 64-hex -ExpectedLauncherSha256.
2. Verifies pinned Node 24 Authenticode signature/version, all 7 staged .mjs script SHA-256 pins,
   and installed C:\opt\rblvnt-release-runner\disabled.cjs SHA-256 BEFORE invoking the launcher.
3. Invokes verified disabled.cjs for --print-manifest and --check-config (confirming enabled=false,
   durableState=true, providersConfigured=false).
4. Verifies scheduled task RBLVNT-Disabled-Runner is Disabled, S4U, LeastPrivilege, rblvnt-runner,
   references disabled.cjs, and contains zero inline secrets.
5. Enforces strict protected ACL verification on RELEASE_LAB_AUDIT_TOKEN_FILE:
   protected inheritance, approved principals only, zero Deny rules, complete Read permissions
   for rblvnt-runner, and zero mutation/admin permissions (never reading token bytes).
6. Confirms port 127.0.0.1:8788 is closed and idle.

Optional S4U disabled-start drill requires EXPLICIT, SEPARATE AUTHORIZATION:
pass BOTH -RunS4uDrill AND -AuthorizeS4uDrill 'AUTHORIZED-DISABLED-S4U-DRILL' (elevated Admin).
Cleanup is strictly fail-closed: never suppresses cleanup failures, verifies task is stopped and
Disabled and port 8788 refuses connections (including on failure paths), and reports any failed
cleanup explicitly.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExpectedLauncherSha256,
    [switch]$RunS4uDrill,
    [string]$AuthorizeS4uDrill = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CodeRoot         = 'C:\opt\rblvnt-release-runner'
$ScriptsDir       = Join-Path $CodeRoot 'scripts'
$LauncherPath     = Join-Path $CodeRoot 'disabled.cjs'
$NodeExe          = 'C:\Program Files\RBLVNT-Node24\node.exe'
$StateDbPath      = 'C:\ProgramData\rblvnt-release-runner\state.sqlite'
$AuditTokenPath   = 'C:\ProgramData\rblvnt-release-runner\secrets\lab-audit-token.txt'
$TaskName         = 'RBLVNT-Disabled-Runner'
$ExpectedUser     = 'rblvnt-runner'
$ExpectedManifest = '077530f7890f510210eddc5b4f3fc1ea5733c18b7366bc1459fe63d006b85bd1'
$RequiredS4uAuthToken = 'AUTHORIZED-DISABLED-S4U-DRILL'

$ExpectedPins = [ordered]@{
    'release-dispatcher.mjs'      = 'eaeeb407e98009d40029c1628fcd35e937c0a538d5b4f5ecc2fc784b3c08b91d'
    'release-identities.mjs'      = '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'
    'release-credentials.mjs'     = 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'
    'release-adapters.mjs'        = 'fe112695743ea750ddbb7d434b972d8e3396ab2ab4eb7fda144e443e38f446db'
    'release-runner.mjs'          = 'f9e7b610619864425f2c8a7e84678f70024dff465cb604fb0378e769a9f057c8'
    'release-bootstrap-specs.mjs' = 'd5c19030c5c41bebf0e309715b3a13db5c2c50329c40955bbec1d99ed3905433'
    'release-runner-cli.mjs'      = 'a20a829a52eea9370678c6b495198724316819d24356880acd303523f7153f04'
}

function Assert-ValidSha256 {
    param(
        [string]$Value,
        [string]$Name = 'ExpectedLauncherSha256'
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Mandatory $Name is missing or empty."
    }
    $trimmed = $Value.Trim()
    if ($trimmed -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid ${Name}: must be a 64-character hexadecimal SHA-256 digest."
    }
    return $trimmed.ToLowerInvariant()
}

function Assert-S4uDrillAuthorization {
    param(
        [bool]$Requested,
        [string]$AuthorizationValue
    )
    if (-not $Requested) {
        if (-not [string]::IsNullOrWhiteSpace($AuthorizationValue)) {
            throw 'Refusing ambiguous invocation: -AuthorizeS4uDrill supplied without -RunS4uDrill.'
        }
        return $false
    }
    if ($AuthorizationValue -cne 'AUTHORIZED-DISABLED-S4U-DRILL') {
        throw "S4U drill refused: explicit separate authorization required (-AuthorizeS4uDrill 'AUTHORIZED-DISABLED-S4U-DRILL')."
    }
    return $true
}

function Assert-ProtectedAuditTokenAcl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [string]$RunnerAccount = 'rblvnt-runner',
        [string[]]$ExtraApprovedPrincipals = @()
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Protected audit token file missing: $Path"
    }
    $len = (Get-Item -LiteralPath $Path).Length
    if ($len -lt 40 -or $len -gt 256) {
        throw "Unexpected audit token file size ($len bytes) at $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) {
        throw "ACL inheritance is NOT protected (disabled) on $Path"
    }

    $approvedLookup = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @(
        'BUILTIN\Administrators',
        'NT AUTHORITY\SYSTEM',
        $RunnerAccount,
        "$env:COMPUTERNAME\$RunnerAccount"
    ) + $ExtraApprovedPrincipals) {
        if (-not [string]::IsNullOrWhiteSpace($p)) { [void]$approvedLookup.Add($p) }
    }

    $requiredReadBits = [int](
        [Security.AccessControl.FileSystemRights]::ReadData -bor
        [Security.AccessControl.FileSystemRights]::ReadAttributes -bor
        [Security.AccessControl.FileSystemRights]::ReadExtendedAttributes -bor
        [Security.AccessControl.FileSystemRights]::ReadPermissions
    )
    # Pure mutation/admin bits only (excludes composite Modify/FullControl which overlap Read bits)
    $prohibitedMutationBits = [int](
        [Security.AccessControl.FileSystemRights]::Write -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership
    )

    $runnerAllowBits = 0
    foreach ($rule in $acl.Access) {
        if ($rule.IsInherited) {
            throw "Unexpected inherited ACE for '$($rule.IdentityReference.Value)' on $Path"
        }
        $acct = $rule.IdentityReference.Value
        if (-not $approvedLookup.Contains($acct)) {
            throw "Unapproved ACL principal '$acct' on $Path"
        }
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) {
            throw "Conflicting Deny ACE present for '$acct' ($($rule.FileSystemRights)) on $Path"
        }
        if ($acct -ieq $RunnerAccount -or $acct -ieq "$env:COMPUTERNAME\$RunnerAccount") {
            $bits = [int]$rule.FileSystemRights
            if (($bits -band $prohibitedMutationBits) -ne 0) {
                throw "Security violation: $RunnerAccount has prohibited mutation/admin rights ($($rule.FileSystemRights)) on $Path"
            }
            $runnerAllowBits = $runnerAllowBits -bor $bits
        }
    }

    if (($runnerAllowBits -band $requiredReadBits) -ne $requiredReadBits) {
        throw "ACL violation: $RunnerAccount lacks complete Read permissions on $Path (haveBits=$runnerAllowBits, requiredBits=$requiredReadBits)"
    }
    return [pscustomobject]@{
        ok             = $true
        path           = $Path
        sizeBytes      = $len
        protected      = $true
        runnerAccount  = $RunnerAccount
        runnerReadOnly = $true
    }
}

function Test-LoopbackPortClosed {
    param([int]$Port = 8788)
    $listening = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if ($listening.Count -gt 0) {
        return $false
    }
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect('127.0.0.1', $Port, $null, $null)
        $connected = $ar.AsyncWaitHandle.WaitOne(400, $false) -and $tcp.Connected
        if ($connected) {
            try { $tcp.EndConnect($ar) } catch { }
            return $false
        }
        return $true
    } catch {
        return $true
    } finally {
        $tcp.Dispose()
    }
}

function Invoke-FailClosedS4uCleanup {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$GetTaskState,
        [Parameter(Mandatory = $true)]
        [scriptblock]$StopTask,
        [Parameter(Mandatory = $true)]
        [scriptblock]$DisableTask,
        [Parameter(Mandatory = $true)]
        [scriptblock]$GetTaskEnabledFlag,
        [Parameter(Mandatory = $true)]
        [scriptblock]$IsPortClosed,
        [int]$WaitAttempts = 15,
        [int]$WaitIntervalMs = 300
    )
    $errors = New-Object System.Collections.Generic.List[string]

    try {
        $st = & $GetTaskState
        if ($st -eq 'Running') {
            & $StopTask
        }
    } catch {
        $errors.Add("Stop-ScheduledTask failed: $($_.Exception.Message)")
    }

    try {
        & $DisableTask
    } catch {
        $errors.Add("Disable-ScheduledTask failed: $($_.Exception.Message)")
    }

    $stoppedOk = $false
    $disabledOk = $false
    $portClosedOk = $false
    for ($i = 0; $i -lt $WaitAttempts; $i++) {
        try {
            $curState = & $GetTaskState
            $stoppedOk = ($curState -ne 'Running')
            $disabledFlag = & $GetTaskEnabledFlag
            $disabledOk = ($curState -eq 'Disabled' -and $disabledFlag -eq 'false')
        } catch {
            $stoppedOk = $false
            $disabledOk = $false
        }
        try {
            $portClosedOk = [bool](& $IsPortClosed)
        } catch {
            $portClosedOk = $false
        }
        if ($stoppedOk -and $disabledOk -and $portClosedOk) { break }
        Start-Sleep -Milliseconds $WaitIntervalMs
    }

    if (-not $stoppedOk) {
        $errors.Add('Cleanup verification failed: scheduled task is still Running.')
    }
    if (-not $disabledOk) {
        $errors.Add('Cleanup verification failed: scheduled task is not confirmed Disabled (Settings.Enabled=false).')
    }
    if (-not $portClosedOk) {
        $errors.Add('Cleanup verification failed: loopback port 127.0.0.1:8788 is still open/listening.')
    }

    return [pscustomobject]@{
        ok         = ($errors.Count -eq 0)
        stopped    = $stoppedOk
        disabled   = $disabledOk
        portClosed = $portClosedOk
        errors     = @($errors)
    }
}

# Validate mandatory approved launcher hash & S4U authorization BEFORE touching anything
$ApprovedLauncherSha256 = Assert-ValidSha256 -Value $ExpectedLauncherSha256 -Name 'ExpectedLauncherSha256'
$S4uAuthorized = Assert-S4uDrillAuthorization -Requested ([bool]$RunS4uDrill.IsPresent) -AuthorizationValue $AuthorizeS4uDrill

Write-Output '=== 1. Pre-Execution Integrity Verification (Node 24, 7 Scripts, Approved Launcher SHA-256) ==='
if (-not (Test-Path -LiteralPath $NodeExe -PathType Leaf)) {
    throw "Pinned Node 24 binary missing: $NodeExe"
}
$sig = Get-AuthenticodeSignature -LiteralPath $NodeExe
if ($sig.Status -ne 'Valid') {
    throw "Node 24 Authenticode signature invalid: $($sig.Status)"
}
$nodeVer = (& $NodeExe -v).Trim()
if ($nodeVer -notmatch '^v24\.') {
    throw "Unexpected Node version: $nodeVer (expected v24.x)"
}
Write-Output "PASS Node runtime: $NodeExe $nodeVer (Signature=$($sig.Status))"

foreach ($name in $ExpectedPins.Keys) {
    $fp = Join-Path $ScriptsDir $name
    if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
        throw "Missing staged script: $fp"
    }
    $actual = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedPins[$name]) {
        throw "Staged script hash mismatch for $name (expected $($ExpectedPins[$name]), got $actual)"
    }
}
Write-Output 'PASS All 7 staged .mjs script SHA-256 pins verified'

if (-not (Test-Path -LiteralPath $LauncherPath -PathType Leaf)) {
    throw "Installed launcher missing: $LauncherPath"
}
$launcherSha = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($launcherSha -ne $ApprovedLauncherSha256) {
    throw "Refusing execution: installed launcher SHA-256 mismatch (expected $ApprovedLauncherSha256, got $launcherSha)"
}
Write-Output "PASS Installed launcher verified BEFORE execution: $LauncherPath (SHA256=$launcherSha)"

Write-Output '=== 2. Verified Launcher --print-manifest & --check-config ==='
$manifestJson = (& $NodeExe $LauncherPath $StateDbPath --print-manifest) | Out-String
if ($LASTEXITCODE -ne 0) { throw "--print-manifest failed: $manifestJson" }
$manifestObj = $manifestJson.Trim() | ConvertFrom-Json
if ($manifestObj.manifestSha256 -ne $ExpectedManifest) {
    throw "Manifest6 mismatch: $($manifestObj.manifestSha256)"
}
Write-Output "PASS Manifest6: $($manifestObj.manifestSha256)"

$checkJson = (& $NodeExe $LauncherPath $StateDbPath --check-config) | Out-String
if ($LASTEXITCODE -ne 0) { throw "--check-config failed: $checkJson" }
$checkObj = $checkJson.Trim() | ConvertFrom-Json
if (-not ($checkObj.ok -eq $true -and $checkObj.enabled -eq $false -and $checkObj.durableState -eq $true -and $checkObj.providersConfigured -eq $false)) {
    throw "Unexpected --check-config: $checkJson"
}
Write-Output "PASS --check-config: $($checkJson.Trim())"

Write-Output '=== 3. Scheduled Task Security Posture ==='
$taskXml = Export-ScheduledTask -TaskName $TaskName
[xml]$doc = $taskXml
$enabled   = $doc.Task.Settings.Enabled
$userId    = $doc.Task.Principals.Principal.UserId
$logonType = $doc.Task.Principals.Principal.LogonType
$runLevel  = $doc.Task.Principals.Principal.RunLevel
$cmd       = $doc.Task.Actions.Exec.Command
$args      = $doc.Task.Actions.Exec.Arguments
if ($enabled -ne 'false' -or $logonType -ne 'S4U' -or $runLevel -ne 'LeastPrivilege' -or $userId -notmatch "(^|\\)$ExpectedUser$") {
    throw "Task security posture mismatch: Enabled=$enabled User=$userId Logon=$logonType Level=$runLevel"
}
if ($args -notlike '*disabled.cjs*') {
    throw "Task arguments do not point to disabled.cjs: $args"
}
if ($taskXml -match 'RELEASE_LAB_AUDIT_TOKEN\s*=|Bearer\s|PRIVATE_KEY') {
    throw 'Inline secret detected in task XML!'
}
Write-Output "PASS Task XML: Enabled=$enabled User=$userId LogonType=$logonType RunLevel=$runLevel"
Write-Output "     Exec: $cmd $args"

Write-Output '=== 4. Audit Credential File ACL Proof (Consistent Fail-Closed Verification) ==='
$aclResult = Assert-ProtectedAuditTokenAcl -Path $AuditTokenPath -RunnerAccount $ExpectedUser
Write-Output "PASS Audit token ACL: protected=$($aclResult.protected), approved principals only, zero Deny rules, $ExpectedUser Read-only (size=$($aclResult.sizeBytes) bytes; contents never read)"

Write-Output '=== 5. Port 127.0.0.1:8788 Idle Check ==='
if (-not (Test-LoopbackPortClosed -Port 8788)) {
    throw 'Unexpected listener already active on 127.0.0.1:8788!'
}
Write-Output 'PASS Port 127.0.0.1:8788 is closed (runner idle)'

if (-not $S4uAuthorized) {
    Write-Output "=== READ-ONLY VERIFICATION PASSED (task untouched; S4U drill requires -RunS4uDrill -AuthorizeS4uDrill '$RequiredS4uAuthToken') ==="
    exit 0
}

# Elevated Administrator check required only for authorized S4U drill
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Authorized S4U drill requires an elevated Administrator session.'
}

Write-Output '=== 6. Explicitly Authorized 2-Cycle Disabled S4U Drill (#548 parity, RELEASE_DISPATCHER_ENABLED=false) ==='
for ($cycle = 1; $cycle -le 2; $cycle++) {
    Write-Output "--- Cycle $cycle / 2 ---"
    $cycleError = $null
    try {
        # Task Scheduler requires Enabled=true only while starting; fail-closed finally ALWAYS stops, disables, and verifies port closure.
        Enable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop

        $health = $null
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Milliseconds 300
            try {
                $resp = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8788/healthz' -TimeoutSec 2
                if ($resp.StatusCode -eq 200) { $health = $resp.Content | ConvertFrom-Json; break }
            } catch { }
        }
        if (-not $health) { throw "Cycle ${cycle}: /healthz did not respond on 127.0.0.1:8788" }
        if ($health.enabled -ne $false -or $health.status -ne 'DISPATCHER_DISABLED' -or $health.durableState -ne $true) {
            throw "Cycle ${cycle}: unexpected /healthz payload: $($health | ConvertTo-Json -Compress)"
        }

        # Confirm loopback-only binding (never 0.0.0.0 or ::)
        $bind = @(Get-NetTCPConnection -LocalPort 8788 -State Listen -ErrorAction Stop)
        if ($bind.Count -eq 0 -or ($bind | Where-Object { $_.LocalAddress -ne '127.0.0.1' })) {
            throw "Cycle ${cycle}: non-loopback listener detected!"
        }

        # Confirm mutating endpoints fail closed with HTTP 503 DISPATCHER_DISABLED
        foreach ($ep in @('/v1/authorizations', '/v1/releases')) {
            $statusCode = 0
            $bodyText = ''
            try {
                Invoke-WebRequest -UseBasicParsing -Method Post -Uri "http://127.0.0.1:8788$ep" -ContentType 'application/json' -Body '{}' -TimeoutSec 2 | Out-Null
            } catch {
                if ($_.Exception.Response) {
                    $statusCode = [int]$_.Exception.Response.StatusCode
                    $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                    $bodyText = $sr.ReadToEnd()
                } else {
                    $bodyText = $_.Exception.Message
                }
            }
            if ($statusCode -ne 503 -or $bodyText -notmatch 'DISPATCHER_DISABLED') {
                throw "Cycle ${cycle}: $ep returned HTTP $statusCode ($bodyText), expected 503 DISPATCHER_DISABLED"
            }
        }
        Write-Output "PASS Cycle ${cycle}: /healthz=DISPATCHER_DISABLED (loopback-only, durableState=true), writes=503"
    } catch {
        $cycleError = $_.Exception.Message
    } finally {
        $cleanup = Invoke-FailClosedS4uCleanup `
            -GetTaskState { (Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop).State.ToString() } `
            -StopTask { Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop } `
            -DisableTask { Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null } `
            -GetTaskEnabledFlag { ([xml](Export-ScheduledTask -TaskName $TaskName)).Task.Settings.Enabled } `
            -IsPortClosed { Test-LoopbackPortClosed -Port 8788 }

        if (-not $cleanup.ok) {
            $cleanupSummary = "CLEANUP_FAILED (Cycle ${cycle}): $($cleanup.errors -join ' | ')"
            if ($cycleError) {
                throw "Cycle ${cycle} failed ($cycleError) AND $cleanupSummary"
            }
            throw $cleanupSummary
        }
    }

    if ($cycleError) {
        throw "Cycle ${cycle} failed (cleanup verified clean -- task stopped/disabled and port 8788 closed): $cycleError"
    }
    Write-Output "PASS Cycle ${cycle}: fail-closed cleanup verified (task stopped & Disabled, 127.0.0.1:8788 closed)"
}

Write-Output '=== ALL DISABLED-MODE VERIFICATION CHECKS PASSED (Task Disabled, #420 HOLD intact) ==='

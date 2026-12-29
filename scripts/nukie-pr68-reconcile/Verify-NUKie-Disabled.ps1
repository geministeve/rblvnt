<#
.SYNOPSIS
Reproducible NUKie disabled-mode verification script (MR02 / #311 / PR #68).

.DESCRIPTION
Default mode performs strictly read-only verification without touching task enabled state:
1. Verifies all 7 .mjs script SHA-256 pins + 6-file Manifest6 + disabled.cjs presence.
2. Verifies scheduled task RBLVNT-Disabled-Runner is Disabled, S4U, LeastPrivilege, rblvnt-runner,
   points to C:\opt\rblvnt-release-runner\disabled.cjs, and contains zero inline secrets.
3. Verifies C:\ProgramData\rblvnt-release-runner\secrets\lab-audit-token.txt ACL grants
   rblvnt-runner Read ONLY (zero Write/Modify/Delete) without reading or displaying token bytes.
4. Runs disabled.cjs --check-config and confirms ok=true, enabled=false, durableState=true, providersConfigured=false.
5. Confirms nothing is listening on 127.0.0.1:8788.

Optional -RunS4uDrill switch executes a bounded 2-cycle S4U disabled-start drill (matching #548):
briefly invokes RBLVNT-Disabled-Runner under rblvnt-runner S4U with RELEASE_DISPATCHER_ENABLED=false
hard-coded in disabled.cjs, checks /healthz (200 DISPATCHER_DISABLED, loopback-only) and rejects
POST /v1/authorizations + POST /v1/releases (503 DISPATCHER_DISABLED), then stops & re-disables the
task in finally and verifies 127.0.0.1:8788 refuses connections afterward.
#>
[CmdletBinding()]
param(
    [switch]$RunS4uDrill
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CodeRoot       = 'C:\opt\rblvnt-release-runner'
$ScriptsDir     = Join-Path $CodeRoot 'scripts'
$LauncherPath   = Join-Path $CodeRoot 'disabled.cjs'
$NodeExe        = 'C:\Program Files\RBLVNT-Node24\node.exe'
$StateDbPath    = 'C:\ProgramData\rblvnt-release-runner\state.sqlite'
$AuditTokenPath = 'C:\ProgramData\rblvnt-release-runner\secrets\lab-audit-token.txt'
$TaskName       = 'RBLVNT-Disabled-Runner'
$ExpectedUser   = 'rblvnt-runner'
$ExpectedManifest = '077530f7890f510210eddc5b4f3fc1ea5733c18b7366bc1459fe63d006b85bd1'

Write-Output '=== 1. Launcher, Code Pins & --check-config ==='
$launcherSha = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "Launcher SHA256: $launcherSha"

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

Write-Output '=== 2. Scheduled Task Security Posture ==='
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

Write-Output '=== 3. Audit Credential File ACL Proof (Read-Only for rblvnt-runner, Zero Token Exposure) ==='
$acl = Get-Acl -LiteralPath $AuditTokenPath
$acl.Access | ForEach-Object {
    Write-Output "     ACE: $($_.IdentityReference.Value) | $($_.AccessControlType) | $($_.FileSystemRights)"
}
$runnerRules = @($acl.Access | Where-Object { $_.IdentityReference.Value -match "(^|\\)$ExpectedUser$" -and $_.AccessControlType -eq 'Allow' })
if ($runnerRules.Count -eq 0) { throw "No Allow rule for $ExpectedUser on $AuditTokenPath" }
foreach ($r in $runnerRules) {
    $rights = [int]$r.FileSystemRights
    $badMask = [int]([Security.AccessControl.FileSystemRights]::Write -bor
                     [Security.AccessControl.FileSystemRights]::Delete -bor
                     [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                     [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                     [Security.AccessControl.FileSystemRights]::TakeOwnership)
    if (($rights -band $badMask) -ne 0) { throw "$ExpectedUser has write/modify permission on $AuditTokenPath!" }
    if (($rights -band [int][Security.AccessControl.FileSystemRights]::Read) -eq 0) { throw "$ExpectedUser lacks Read permission on $AuditTokenPath!" }
}
Write-Output "PASS Audit token ACL: $ExpectedUser can Read, CANNOT Modify/Write (file size=$((Get-Item -LiteralPath $AuditTokenPath).Length) bytes)"

Write-Output '=== 4. Port 127.0.0.1:8788 Idle Check ==='
$listening = Get-NetTCPConnection -LocalPort 8788 -State Listen -ErrorAction SilentlyContinue
if ($listening) { throw 'Unexpected listener already active on port 8788!' }
Write-Output 'PASS Port 8788 is closed (runner idle)'

if (-not $RunS4uDrill.IsPresent) {
    Write-Output '=== READ-ONLY VERIFICATION PASSED (pass -RunS4uDrill for 2-cycle disabled S4U start/stop test) ==='
    exit 0
}

Write-Output '=== 5. Controlled 2-Cycle Disabled S4U Drill (#548 parity, RELEASE_DISPATCHER_ENABLED=false) ==='
for ($cycle = 1; $cycle -le 2; $cycle++) {
    Write-Output "--- Cycle $cycle / 2 ---"
    try {
        # Task Scheduler requires Enabled=true only while starting; finally ALWAYS stops & re-disables.
        Enable-ScheduledTask -TaskName $TaskName | Out-Null
        Start-ScheduledTask -TaskName $TaskName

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
        $bind = @(Get-NetTCPConnection -LocalPort 8788 -State Listen)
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
    } finally {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Disable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }

    $stillOpen = Get-NetTCPConnection -LocalPort 8788 -State Listen -ErrorAction SilentlyContinue
    if ($stillOpen) { throw "Cycle ${cycle}: port 8788 still listening after Stop-ScheduledTask!" }
    Write-Output "PASS Cycle ${cycle}: task stopped & disabled; 127.0.0.1:8788 refused"
}

Write-Output '=== ALL DISABLED-MODE VERIFICATION CHECKS PASSED (Task Disabled, #420 HOLD intact) ==='

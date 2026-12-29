<#
.SYNOPSIS
Manual rollback script for NUKie PR #68 launcher & scheduled task reconciliation (MR02 / #311).

.DESCRIPTION
Restores the exact original state recorded in backup-manifest.json:
- Verifies backup-manifest.json and backup file SHA-256 integrity before mutating anything.
- If launcherExistedBefore=true: restores disabled.cjs.bak, verifies restored SHA-256, and locks (RX) ACL.
- If launcherExistedBefore=false: removes newly installed disabled.cjs and verifies it is absent.
- Restores original RBLVNT-Disabled-Runner.xml, disables the task, and confirms Disabled state.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CodeRoot     = 'C:\opt\rblvnt-release-runner'
$LauncherPath = Join-Path $CodeRoot 'disabled.cjs'
$TaskName     = 'RBLVNT-Disabled-Runner'
$ExpectedUser = 'rblvnt-runner'
$utf8NoBom    = New-Object System.Text.UTF8Encoding($false)

function Invoke-ManualBackupRestore {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BackupDir,
        [string]$DefaultLauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs',
        [string]$RunnerAccount = 'rblvnt-runner',
        [switch]$SkipAclLock,
        [scriptblock]$ApplyTaskXml = $null
    )
    $manifestPath = Join-Path $BackupDir 'backup-manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Backup manifest missing: $manifestPath (cannot safely determine prior launcher existence)"
    }
    $manifest = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($null -eq $manifest.PSObject.Properties['launcherExistedBefore']) {
        throw "Backup manifest invalid: missing boolean 'launcherExistedBefore'"
    }
    $existedBefore = [bool]$manifest.launcherExistedBefore
    $targetLauncher = if ($manifest.launcherPath) { [string]$manifest.launcherPath } else { $DefaultLauncherPath }
    $taskXmlFile = if ($manifest.taskXmlBackupFile) { [string]$manifest.taskXmlBackupFile } else { 'RBLVNT-Disabled-Runner.xml' }
    $bakTaskXml = Join-Path $BackupDir $taskXmlFile

    if (-not (Test-Path -LiteralPath $bakTaskXml -PathType Leaf)) {
        throw "Backup task XML not found: $bakTaskXml"
    }
    if ([string]::IsNullOrWhiteSpace([string]$manifest.taskXmlBackupSha256)) {
        throw 'Backup manifest missing taskXmlBackupSha256.'
    }
    $actualXmlSha = (Get-FileHash -LiteralPath $bakTaskXml -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualXmlSha -ne ([string]$manifest.taskXmlBackupSha256).ToLowerInvariant()) {
        throw "Backup task XML SHA-256 mismatch (expected $($manifest.taskXmlBackupSha256), got $actualXmlSha)"
    }

    $launcherAction = ''
    if ($existedBefore) {
        $bakLauncherFile = if ($manifest.launcherBackupFile) { [string]$manifest.launcherBackupFile } else { 'disabled.cjs.bak' }
        $bakLauncher = Join-Path $BackupDir $bakLauncherFile
        if (-not (Test-Path -LiteralPath $bakLauncher -PathType Leaf)) {
            throw "Backup launcher missing despite launcherExistedBefore=true: $bakLauncher"
        }
        if ([string]::IsNullOrWhiteSpace([string]$manifest.launcherBackupSha256)) {
            throw 'Backup manifest missing launcherBackupSha256 despite launcherExistedBefore=true.'
        }
        $actualBakSha = (Get-FileHash -LiteralPath $bakLauncher -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualBakSha -ne ([string]$manifest.launcherBackupSha256).ToLowerInvariant()) {
            throw "Backup launcher SHA-256 mismatch (expected $($manifest.launcherBackupSha256), got $actualBakSha)"
        }
        Copy-Item -LiteralPath $bakLauncher -Destination $targetLauncher -Force
        if (-not $SkipAclLock.IsPresent) {
            & icacls $targetLauncher /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${RunnerAccount}:(RX)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed restoring ACL on $targetLauncher" }
        }
        $restoredSha = (Get-FileHash -LiteralPath $targetLauncher -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($restoredSha -ne $actualBakSha) {
            throw "Restored launcher SHA-256 verification failed ($restoredSha != $actualBakSha)"
        }
        $launcherAction = "restored:$restoredSha"
    } else {
        if (Test-Path -LiteralPath $targetLauncher) {
            Remove-Item -LiteralPath $targetLauncher -Force
        }
        if (Test-Path -LiteralPath $targetLauncher) {
            throw "Failed to remove newly installed launcher during rollback: $targetLauncher"
        }
        $launcherAction = 'removed_newly_installed_launcher'
    }

    $xmlText = [System.IO.File]::ReadAllText($bakTaskXml, [System.Text.Encoding]::UTF8)
    if ($null -ne $ApplyTaskXml) {
        & $ApplyTaskXml $xmlText
    }
    return [pscustomobject]@{
        ok                    = $true
        launcherExistedBefore = $existedBefore
        launcherPath          = $targetLauncher
        launcherAction        = $launcherAction
        taskXmlSha256         = $actualXmlSha
    }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Must run elevated as Administrator.'
}

$res = Invoke-ManualBackupRestore `
    -BackupDir $BackupDir `
    -DefaultLauncherPath $LauncherPath `
    -RunnerAccount $ExpectedUser `
    -ApplyTaskXml {
        param($xmlText)
        $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        if ($t.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        }
        Register-ScheduledTask -TaskName $TaskName -Xml $xmlText -Force | Out-Null
        Disable-ScheduledTask -TaskName $TaskName -ErrorAction Stop | Out-Null
        $after = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        $afterXml = [xml](Export-ScheduledTask -TaskName $TaskName)
        if ($after.State -ne 'Disabled' -or $afterXml.Task.Settings.Enabled -ne 'false') {
            throw "Post-rollback task verification failed: State=$($after.State) Enabled=$($afterXml.Task.Settings.Enabled)"
        }
    }

Write-Output "OK  Rollback complete: launcherExistedBefore=$($res.launcherExistedBefore) action=$($res.launcherAction) task=$TaskName (Disabled)"

<#
.SYNOPSIS
Manual rollback script for NUKie PR #68 launcher & scheduled task reconciliation.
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

$bakLauncher = Join-Path $BackupDir 'disabled.cjs.bak'
$bakTaskXml  = Join-Path $BackupDir 'RBLVNT-Disabled-Runner.xml'

if (-not (Test-Path -LiteralPath $bakTaskXml -PathType Leaf)) {
    throw "Backup task XML not found: $bakTaskXml"
}

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $bakLauncher -PathType Leaf) {
    Copy-Item -LiteralPath $bakLauncher -Destination $LauncherPath -Force
    & icacls $LauncherPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${ExpectedUser}:(RX)" | Out-Null
    Write-Output "Restored $LauncherPath from $bakLauncher"
}

$xmlText = [System.IO.File]::ReadAllText($bakTaskXml, $utf8NoBom)
Register-ScheduledTask -TaskName $TaskName -Xml $xmlText -Force | Out-Null
Disable-ScheduledTask -TaskName $TaskName | Out-Null
Write-Output "Restored scheduled task $TaskName from $bakTaskXml (task remains DISABLED)"

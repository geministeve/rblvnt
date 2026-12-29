<#
.SYNOPSIS
Manual rollback script for NUKie PR #68 launcher & scheduled task reconciliation (MR02 / #311).

.DESCRIPTION
Restores ONLY components recorded as actually modified in backup-manifest.json:
- Enforces the fixed, approved launcher destination C:\opt\rblvnt-release-runner\disabled.cjs and
  rejects mismatched manifest destinations before any filesystem mutation.
- Validates launcherExistedBefore, launcherModified, and taskModified as actual Booleans and
  constrains backup filenames to their exact expected locations within BackupDir
  (RBLVNT-Disabled-Runner.xml and disabled.cjs.bak).
- Verifies backup-manifest.json and backup file SHA-256 integrity before mutating anything.
- If launcherModified=true and launcherExistedBefore=true: restores disabled.cjs.bak, verifies
  restored SHA-256, and locks (RX) ACL.
- If launcherModified=true and launcherExistedBefore=false: removes newly installed disabled.cjs
  and verifies it is absent.
- If launcherModified=false: skips launcher filesystem mutation.
- If taskModified=false (launcher-only reconciliation): skips all scheduled-task registration,
  modification, and disabling operations, and performs a read-only Disabled-state verification.
- If taskModified=true (legacy manifests): restores original RBLVNT-Disabled-Runner.xml, disables
  the task, and confirms Disabled state.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CodeRoot     = 'C:\opt\rblvnt-release-runner'
$LauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs'
$TaskName     = 'RBLVNT-Disabled-Runner'
$ExpectedUser = 'rblvnt-runner'
$utf8NoBom    = New-Object System.Text.UTF8Encoding($false)

function Resolve-ConstrainedBackupFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BackupRoot,
        [Parameter(Mandatory = $true)]
        [string]$ManifestValue,
        [Parameter(Mandatory = $true)]
        [string]$ExpectedFileName,
        [Parameter(Mandatory = $true)]
        [string]$FieldName
    )
    if ($ManifestValue -cne $ExpectedFileName) {
        throw "Backup manifest invalid: '$FieldName' must be exact '$ExpectedFileName' (got '$ManifestValue')."
    }
    if ($ManifestValue.IndexOfAny([char[]]@('\', '/', ':')) -ge 0 -or $ManifestValue -match '\.\.') {
        throw "Backup manifest invalid: '$FieldName' contains prohibited path characters."
    }
    $resolved = [System.IO.Path]::GetFullPath((Join-Path $BackupRoot $ExpectedFileName))
    $parentDir = [System.IO.Path]::GetDirectoryName($resolved).TrimEnd('\')
    if ($parentDir -ine $BackupRoot -or [System.IO.Path]::GetFileName($resolved) -cne $ExpectedFileName) {
        throw "Backup manifest invalid: resolved path for '$FieldName' escapes backup directory."
    }
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        throw "Expected backup file not found: $resolved"
    }
    $item = Get-Item -LiteralPath $resolved -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing backup file '$resolved': reparse points/symlinks are prohibited."
    }
    return $resolved
}

function Invoke-ManualBackupRestore {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BackupDir,
        [string]$ApprovedLauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs',
        [string]$ExpectedTaskName = 'RBLVNT-Disabled-Runner',
        [string]$RunnerAccount = 'rblvnt-runner',
        [switch]$SkipAclLock,
        [scriptblock]$ApplyTaskXml = $null,
        [scriptblock]$VerifyTaskReadOnly = $null
    )
    if ([string]::IsNullOrWhiteSpace($BackupDir) -or -not (Test-Path -LiteralPath $BackupDir -PathType Container)) {
        throw "Backup directory not found: $BackupDir"
    }
    $backupRoot = [System.IO.Path]::GetFullPath($BackupDir).TrimEnd('\')
    $manifestPath = [System.IO.Path]::GetFullPath((Join-Path $backupRoot 'backup-manifest.json'))
    if ([System.IO.Path]::GetDirectoryName($manifestPath).TrimEnd('\') -ine $backupRoot) {
        throw 'Backup manifest path escaped backup directory.'
    }
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Backup manifest missing: $manifestPath (cannot safely determine prior launcher existence)"
    }
    $manifestItem = Get-Item -LiteralPath $manifestPath -Force
    if (($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing backup manifest '$manifestPath': reparse points/symlinks are prohibited."
    }

    $manifest = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($null -eq $manifest) {
        throw 'Backup manifest invalid: empty JSON.'
    }

    # 1. Validate launcherExistedBefore and explicit mutation tracking flags as actual JSON Booleans
    $existedProp = $manifest.PSObject.Properties['launcherExistedBefore']
    if ($null -eq $existedProp -or -not ($existedProp.Value -is [bool])) {
        throw "Backup manifest invalid: 'launcherExistedBefore' must be an actual Boolean (true/false)."
    }
    $existedBefore = [bool]$existedProp.Value

    $schemaProp = $manifest.PSObject.Properties['schemaVersion']
    $schemaVer = if ($null -ne $schemaProp -and $null -ne $schemaProp.Value) { [int]$schemaProp.Value } else { 1 }

    $launcherModProp = $manifest.PSObject.Properties['launcherModified']
    if ($null -ne $launcherModProp) {
        if (-not ($launcherModProp.Value -is [bool])) {
            throw "Backup manifest invalid: 'launcherModified' must be an actual Boolean (true/false)."
        }
        $launcherModified = [bool]$launcherModProp.Value
    } else {
        if ($schemaVer -ge 2) {
            throw "Backup manifest invalid: schemaVersion $schemaVer requires Boolean 'launcherModified'."
        }
        $launcherModified = $true
    }

    $taskModProp = $manifest.PSObject.Properties['taskModified']
    if ($null -ne $taskModProp) {
        if (-not ($taskModProp.Value -is [bool])) {
            throw "Backup manifest invalid: 'taskModified' must be an actual Boolean (true/false)."
        }
        $taskModified = [bool]$taskModProp.Value
    } else {
        if ($schemaVer -ge 2) {
            throw "Backup manifest invalid: schemaVersion $schemaVer requires Boolean 'taskModified'."
        }
        $taskModified = $true
    }

    # 2. Validate taskName if present
    $taskNameProp = $manifest.PSObject.Properties['taskName']
    if ($null -ne $taskNameProp -and $null -ne $taskNameProp.Value) {
        if (-not ($taskNameProp.Value -is [string]) -or ($taskNameProp.Value -cne $ExpectedTaskName)) {
            throw "Backup manifest invalid: taskName='$($taskNameProp.Value)' (expected '$ExpectedTaskName')."
        }
    }

    # 3. Enforce fixed, approved launcher destination (reject mismatched/relative/missing destinations BEFORE mutation)
    $canonicalApproved = [System.IO.Path]::GetFullPath($ApprovedLauncherPath)
    $lpProp = $manifest.PSObject.Properties['launcherPath']
    if ($null -eq $lpProp -or -not ($lpProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($lpProp.Value)) {
        throw "Backup manifest invalid: missing required string 'launcherPath' (expected '$canonicalApproved')."
    }
    $manifestLauncher = $lpProp.Value
    if ($manifestLauncher -match '\.\.' -or $manifestLauncher -ine $canonicalApproved -or
        [System.IO.Path]::GetFullPath($manifestLauncher) -ine $canonicalApproved) {
        throw "Backup manifest destination mismatch: '$manifestLauncher' is not the approved destination '$canonicalApproved'."
    }
    $targetLauncher = $canonicalApproved

    # 4. Constrain task XML backup file strictly to BackupDir\RBLVNT-Disabled-Runner.xml and verify SHA-256
    $taskXmlFileProp = $manifest.PSObject.Properties['taskXmlBackupFile']
    if ($null -eq $taskXmlFileProp -or -not ($taskXmlFileProp.Value -is [string])) {
        throw "Backup manifest invalid: missing required string 'taskXmlBackupFile'."
    }
    $bakTaskXml = Resolve-ConstrainedBackupFile `
        -BackupRoot $backupRoot `
        -ManifestValue $taskXmlFileProp.Value `
        -ExpectedFileName 'RBLVNT-Disabled-Runner.xml' `
        -FieldName 'taskXmlBackupFile'

    $taskXmlShaProp = $manifest.PSObject.Properties['taskXmlBackupSha256']
    if ($null -eq $taskXmlShaProp -or -not ($taskXmlShaProp.Value -is [string]) -or ($taskXmlShaProp.Value.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
        throw 'Backup manifest invalid: taskXmlBackupSha256 must be a 64-character hex SHA-256.'
    }
    $expectedXmlSha = $taskXmlShaProp.Value.Trim().ToLowerInvariant()
    $actualXmlSha = (Get-FileHash -LiteralPath $bakTaskXml -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualXmlSha -ne $expectedXmlSha) {
        throw "Backup task XML SHA-256 mismatch (expected $expectedXmlSha, got $actualXmlSha)"
    }

    # 5. Validate launcher backup file & SHA-256 strictly BEFORE any filesystem or task mutation
    $bakLauncher = $null
    $actualBakSha = $null
    $launcherFileProp = $manifest.PSObject.Properties['launcherBackupFile']
    $launcherShaProp  = $manifest.PSObject.Properties['launcherBackupSha256']
    if ($existedBefore) {
        if ($null -eq $launcherFileProp -or -not ($launcherFileProp.Value -is [string])) {
            throw "Backup manifest invalid: missing required string 'launcherBackupFile' for launcherExistedBefore=true."
        }
        $bakLauncher = Resolve-ConstrainedBackupFile `
            -BackupRoot $backupRoot `
            -ManifestValue $launcherFileProp.Value `
            -ExpectedFileName 'disabled.cjs.bak' `
            -FieldName 'launcherBackupFile'

        if ($null -eq $launcherShaProp -or -not ($launcherShaProp.Value -is [string]) -or ($launcherShaProp.Value.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
            throw 'Backup manifest invalid: launcherBackupSha256 must be a 64-character hex SHA-256 for launcherExistedBefore=true.'
        }
        $expectedBakSha = $launcherShaProp.Value.Trim().ToLowerInvariant()
        $actualBakSha = (Get-FileHash -LiteralPath $bakLauncher -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualBakSha -ne $expectedBakSha) {
            throw "Backup launcher SHA-256 mismatch (expected $expectedBakSha, got $actualBakSha)"
        }
    } else {
        if ($null -ne $launcherFileProp -and $null -ne $launcherFileProp.Value) {
            throw "Backup manifest invalid: 'launcherBackupFile' must be null when launcherExistedBefore=false."
        }
        if ($null -ne $launcherShaProp -and $null -ne $launcherShaProp.Value) {
            throw "Backup manifest invalid: 'launcherBackupSha256' must be null when launcherExistedBefore=false."
        }
    }

    # All manifest, destination, containment, and SHA-256 checks passed; restore ONLY modified components
    $launcherAction = 'skipped_not_modified'
    if ($launcherModified) {
        if ($existedBefore) {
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
    }

    $taskAction = 'skipped_not_modified'
    if ($taskModified) {
        $xmlText = [System.IO.File]::ReadAllText($bakTaskXml, [System.Text.Encoding]::UTF8)
        if ($null -ne $ApplyTaskXml) {
            & $ApplyTaskXml $xmlText
        }
        $taskAction = 'restored'
    } else {
        if ($null -ne $VerifyTaskReadOnly) {
            & $VerifyTaskReadOnly
        }
    }

    return [pscustomobject]@{
        ok                    = $true
        launcherExistedBefore = $existedBefore
        launcherModified      = $launcherModified
        taskModified          = $taskModified
        launcherPath          = $targetLauncher
        launcherAction        = $launcherAction
        taskAction            = $taskAction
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
    -ApprovedLauncherPath $LauncherPath `
    -ExpectedTaskName $TaskName `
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
        $afterEnabledNode = $afterXml.Task.SelectSingleNode("*[local-name()='Settings']/*[local-name()='Enabled']")
        $afterEnabled = if ($null -ne $afterEnabledNode) { [string]$afterEnabledNode.InnerText } else { '' }
        if ($after.State.ToString() -cne 'Disabled' -or $afterEnabled -cne 'false') {
            throw "Post-rollback task verification failed: State=$($after.State) Enabled='$afterEnabled'"
        }
    } `
    -VerifyTaskReadOnly {
        $after = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        $afterXml = [xml](Export-ScheduledTask -TaskName $TaskName)
        $afterEnabledNode = $afterXml.Task.SelectSingleNode("*[local-name()='Settings']/*[local-name()='Enabled']")
        $afterEnabled = if ($null -ne $afterEnabledNode) { [string]$afterEnabledNode.InnerText } else { '' }
        if ($after.State.ToString() -cne 'Disabled' -or $afterEnabled -cne 'false') {
            throw "Read-only post-rollback task check failed: State=$($after.State) Enabled='$afterEnabled' (expected Disabled/false)"
        }
    }

Write-Output "OK  Rollback complete: launcherExistedBefore=$($res.launcherExistedBefore) launcherModified=$($res.launcherModified) launcherAction=$($res.launcherAction) taskModified=$($res.taskModified) taskAction=$($res.taskAction) task=$TaskName (Disabled)"
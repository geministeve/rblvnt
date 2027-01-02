<#
.SYNOPSIS
Manual rollback script for NUKie PR #68 launcher & scheduled task reconciliation (MR02 / #311).

.DESCRIPTION
Restores ONLY components recorded as actually modified in backup-manifest.json:
- Enforces the fixed, approved launcher destination C:\opt\rblvnt-release-runner\disabled.cjs and
  rejects mismatched manifest destinations before any filesystem mutation.
- Validates launcherExistedBefore, launcherModified, taskModified (actual Booleans), and
  launcherMutationState (not_attempted | attempted | completed | indeterminate) and constrains
  backup filenames to their exact expected locations within BackupDir
  (RBLVNT-Disabled-Runner.xml and disabled.cjs.bak).
- Verifies backup-manifest.json and backup file SHA-256 integrity before mutating anything.
- For attempted, indeterminate, or completed launcher mutations (including crash recovery between
  replacement and manifest persistence): verifies actual on-disk launcher hash against original
  and approved SHA-256 hashes before mutating.
  - Restores/removes ONLY when actual on-disk launcher matches approved SHA-256.
  - Skips unnecessary writes when original launcher is intact (or still absent when existedBefore=false).
  - Stops fail-closed and reports MANUAL INTERVENTION REQUIRED without overwriting or deleting
    unexpected or unverifiable launcher states.
- If launcherMutationState=not_attempted: skips launcher filesystem mutation.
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

function Resolve-ManualLauncherRollbackDecision {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LauncherPath,
        [Parameter(Mandatory = $true)]
        [bool]$ExistedBefore,
        [AllowNull()]
        [string]$OriginalSha256 = $null,
        [AllowNull()]
        [string]$ApprovedSha256 = $null,
        [Parameter(Mandatory = $true)]
        [ValidateSet('not_attempted', 'attempted', 'completed', 'indeterminate')]
        [string]$MutationState
    )
    if ($MutationState -eq 'not_attempted') {
        return [pscustomobject]@{
            decision       = 'skip_not_attempted'
            requiresAction = $false
            actualState    = 'not_inspected_not_attempted'
            actualSha256   = $null
            detail         = 'Replacement was never attempted; skipping launcher restoration.'
        }
    }

    $normOrig = if (-not [string]::IsNullOrWhiteSpace($OriginalSha256)) { $OriginalSha256.Trim().ToLowerInvariant() } else { $null }
    $normAppr = if (-not [string]::IsNullOrWhiteSpace($ApprovedSha256)) { $ApprovedSha256.Trim().ToLowerInvariant() } else { $null }

    $exists = $false
    $actualSha = $null
    try {
        if (Test-Path -LiteralPath $LauncherPath) {
            $item = Get-Item -LiteralPath $LauncherPath -Force -ErrorAction Stop
            if ($item.PSIsContainer) {
                return [pscustomobject]@{
                    decision       = 'manual_intervention_required'
                    requiresAction = $false
                    actualState    = 'unexpected_directory'
                    actualSha256   = $null
                    detail         = "Unexpected launcher state: '$LauncherPath' is a directory. Refusing to overwrite or remove."
                }
            }
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                return [pscustomobject]@{
                    decision       = 'manual_intervention_required'
                    requiresAction = $false
                    actualState    = 'unexpected_reparse_point'
                    actualSha256   = $null
                    detail         = "Unexpected launcher state: '$LauncherPath' is a reparse point/symlink. Refusing to overwrite or remove."
                }
            }
            $exists = $true
            $actualSha = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        }
    } catch {
        return [pscustomobject]@{
            decision       = 'manual_intervention_required'
            requiresAction = $false
            actualState    = 'unverifiable'
            actualSha256   = $null
            detail         = "Unable to verify actual launcher state at '$LauncherPath' ($($_.Exception.Message)). Refusing to overwrite or remove."
        }
    }

    if ($ExistedBefore) {
        if (-not $exists) {
            return [pscustomobject]@{
                decision       = 'manual_intervention_required'
                requiresAction = $false
                actualState    = 'unexpected_missing'
                actualSha256   = $null
                detail         = "Unexpected launcher state: prior launcher existed (SHA256=$normOrig) but '$LauncherPath' is missing (mutationState=$MutationState). Refusing blind overwrite; manual intervention required."
            }
        }
        if ($normOrig -and ($actualSha -ceq $normOrig)) {
            return [pscustomobject]@{
                decision       = 'skip_original_intact'
                requiresAction = $false
                actualState    = 'original_intact'
                actualSha256   = $actualSha
                detail         = "Actual launcher SHA-256 ($actualSha) already matches original backup hash; skipping unnecessary restoration."
            }
        }
        if ($normAppr -and ($actualSha -ceq $normAppr)) {
            return [pscustomobject]@{
                decision       = 'restore_from_backup'
                requiresAction = $true
                actualState    = 'approved_installed'
                actualSha256   = $actualSha
                detail         = "Actual launcher SHA-256 ($actualSha) matches approved PR #68 hash (mutationState=$MutationState); restoring original backup."
            }
        }
        return [pscustomobject]@{
            decision       = 'manual_intervention_required'
            requiresAction = $false
            actualState    = 'unexpected_hash'
            actualSha256   = $actualSha
            detail         = "Unexpected launcher state at '$LauncherPath': actual SHA-256=$actualSha matches neither original ($normOrig) nor approved ($normAppr). Refusing to overwrite; manual intervention required."
        }
    } else {
        if (-not $exists) {
            return [pscustomobject]@{
                decision       = 'skip_already_absent'
                requiresAction = $false
                actualState    = 'absent_as_before'
                actualSha256   = $null
                detail         = "No prior launcher existed and '$LauncherPath' is absent; nothing to remove."
            }
        }
        if ($normAppr -and ($actualSha -ceq $normAppr)) {
            return [pscustomobject]@{
                decision       = 'remove_new_launcher'
                requiresAction = $true
                actualState    = 'approved_installed'
                actualSha256   = $actualSha
                detail         = "Actual launcher SHA-256 ($actualSha) matches approved PR #68 hash (no prior launcher existed, mutationState=$MutationState); removing newly installed launcher."
            }
        }
        return [pscustomobject]@{
            decision       = 'manual_intervention_required'
            requiresAction = $false
            actualState    = 'unexpected_hash'
            actualSha256   = $actualSha
            detail         = "Unexpected launcher state at '$LauncherPath': no prior launcher existed, but file is present with unknown SHA-256=$actualSha (expected absent or approved $normAppr). Refusing to delete or overwrite; manual intervention required."
        }
    }
}

function Invoke-ManualBackupRestore {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BackupDir,
        [string]$ApprovedLauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs',
        [string]$ApprovedScriptsDir = '',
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

    $validStates = @('not_attempted', 'attempted', 'completed', 'indeterminate')
    $mutStateProp = $manifest.PSObject.Properties['launcherMutationState']
    if ($null -ne $mutStateProp -and $null -ne $mutStateProp.Value) {
        if (-not ($mutStateProp.Value -is [string]) -or ($validStates -notcontains $mutStateProp.Value)) {
            throw "Backup manifest invalid: 'launcherMutationState' must be one of: not_attempted, attempted, completed, indeterminate (got '$($mutStateProp.Value)')."
        }
        $launcherMutationState = [string]$mutStateProp.Value
    } else {
        $launcherMutationState = if ($launcherModified) { 'completed' } else { 'not_attempted' }
    }
    if ($launcherModified -and ($launcherMutationState -eq 'not_attempted')) {
        throw "Backup manifest invalid: contradictory launcherModified=true with launcherMutationState='not_attempted'."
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

    # 3B. Validate approvedLauncherSha256 (required to verify actual on-disk state whenever mutation was attempted/completed/indeterminate)
    $approvedShaProp = $manifest.PSObject.Properties['approvedLauncherSha256']
    $approvedLauncherSha = $null
    if ($null -ne $approvedShaProp -and $null -ne $approvedShaProp.Value) {
        if (-not ($approvedShaProp.Value -is [string]) -or ($approvedShaProp.Value.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
            throw 'Backup manifest invalid: approvedLauncherSha256 must be a 64-character hex SHA-256.'
        }
        $approvedLauncherSha = $approvedShaProp.Value.Trim().ToLowerInvariant()
    }
    if ($launcherMutationState -ne 'not_attempted' -and [string]::IsNullOrWhiteSpace($approvedLauncherSha)) {
        throw "Backup manifest invalid: 'approvedLauncherSha256' is required to verify actual launcher state when launcherMutationState='$launcherMutationState'."
    }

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

    # 5B. Validate optional stagedScripts array strictly BEFORE any filesystem or task mutation
    $allowedScriptNames = @('release-dispatcher.mjs', 'release-adapters.mjs')
    $canonicalApprovedScripts = if ([string]::IsNullOrWhiteSpace($ApprovedScriptsDir)) {
        [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetDirectoryName($canonicalApproved)) 'scripts'))
    } else {
        [System.IO.Path]::GetFullPath($ApprovedScriptsDir)
    }
    $validatedScripts = New-Object System.Collections.ArrayList
    $seenScriptNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $stagedScriptsProp = $manifest.PSObject.Properties['stagedScripts']
    if ($null -ne $stagedScriptsProp -and $null -ne $stagedScriptsProp.Value) {
        foreach ($entry in @($stagedScriptsProp.Value)) {
            if ($null -eq $entry) {
                throw 'Backup manifest invalid: stagedScripts contains null entry.'
            }
            $nameProp = $entry.PSObject.Properties['name']
            if ($null -eq $nameProp -or -not ($nameProp.Value -is [string]) -or ($allowedScriptNames -notcontains $nameProp.Value)) {
                throw "Backup manifest invalid: stagedScripts entry name '$($nameProp.Value)' is not in allowlist ($($allowedScriptNames -join ', '))."
            }
            $sName = [string]$nameProp.Value
            if (-not $seenScriptNames.Add($sName)) {
                throw "Backup manifest invalid: duplicate stagedScripts entry '$sName'."
            }

            $tpProp = $entry.PSObject.Properties['targetPath']
            $expectedTargetPath = [System.IO.Path]::GetFullPath((Join-Path $canonicalApprovedScripts $sName))
            if ($null -eq $tpProp -or -not ($tpProp.Value -is [string]) -or [string]::IsNullOrWhiteSpace($tpProp.Value)) {
                throw "Backup manifest invalid: missing targetPath for stagedScripts[$sName]."
            }
            if ($tpProp.Value -match '\.\.' -or $tpProp.Value -ine $expectedTargetPath -or
                [System.IO.Path]::GetFullPath($tpProp.Value) -ine $expectedTargetPath) {
                throw "Backup manifest destination mismatch for stagedScripts[$sName]: '$($tpProp.Value)' is not approved '$expectedTargetPath'."
            }

            $bfProp = $entry.PSObject.Properties['backupFile']
            if ($null -eq $bfProp -or -not ($bfProp.Value -is [string])) {
                throw "Backup manifest invalid: missing backupFile for stagedScripts[$sName]."
            }
            $sBakFull = Resolve-ConstrainedBackupFile `
                -BackupRoot $backupRoot `
                -ManifestValue $bfProp.Value `
                -ExpectedFileName "$sName.bak" `
                -FieldName "stagedScripts[$sName].backupFile"

            $bsProp = $entry.PSObject.Properties['backupSha256']
            if ($null -eq $bsProp -or -not ($bsProp.Value -is [string]) -or ($bsProp.Value.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
                throw "Backup manifest invalid: backupSha256 for stagedScripts[$sName] must be a 64-character hex SHA-256."
            }
            $sExpBakSha = $bsProp.Value.Trim().ToLowerInvariant()
            $sActBakSha = (Get-FileHash -LiteralPath $sBakFull -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($sActBakSha -ne $sExpBakSha) {
                throw "Backup script SHA-256 mismatch for $sName (expected $sExpBakSha, got $sActBakSha)"
            }

            $asProp = $entry.PSObject.Properties['approvedSha256']
            if ($null -eq $asProp -or -not ($asProp.Value -is [string]) -or ($asProp.Value.Trim() -notmatch '^[0-9a-fA-F]{64}$')) {
                throw "Backup manifest invalid: approvedSha256 for stagedScripts[$sName] must be a 64-character hex SHA-256."
            }
            $sApprSha = $asProp.Value.Trim().ToLowerInvariant()

            $smProp = $entry.PSObject.Properties['modified']
            if ($null -eq $smProp -or -not ($smProp.Value -is [bool])) {
                throw "Backup manifest invalid: stagedScripts[$sName].modified must be an actual Boolean (true/false)."
            }
            $sModified = [bool]$smProp.Value

            $smsProp = $entry.PSObject.Properties['mutationState']
            if ($null -eq $smsProp -or -not ($smsProp.Value -is [string]) -or ($validStates -notcontains $smsProp.Value)) {
                throw "Backup manifest invalid: stagedScripts[$sName].mutationState must be one of: not_attempted, attempted, completed, indeterminate."
            }
            $sMutState = [string]$smsProp.Value
            if ($sModified -and ($sMutState -eq 'not_attempted')) {
                throw "Backup manifest invalid: contradictory stagedScripts[$sName].modified=true with mutationState='not_attempted'."
            }

            [void]$validatedScripts.Add([pscustomobject]@{
                name           = $sName
                targetPath     = $expectedTargetPath
                backupPath     = $sBakFull
                backupSha256   = $sActBakSha
                approvedSha256 = $sApprSha
                modified       = $sModified
                mutationState  = $sMutState
            })
        }
    }

    # All manifest, destination, containment, and SHA-256 checks passed; verify actual on-disk state and restore ONLY when necessary
    $launcherAction = 'skipped_not_attempted'
    if ($launcherMutationState -eq 'not_attempted') {
        $launcherAction = 'skipped_not_modified'
    } else {
        $decision = Resolve-ManualLauncherRollbackDecision `
            -LauncherPath $targetLauncher `
            -ExistedBefore $existedBefore `
            -OriginalSha256 $actualBakSha `
            -ApprovedSha256 $approvedLauncherSha `
            -MutationState $launcherMutationState

        if ($decision.decision -eq 'manual_intervention_required') {
            throw "MANUAL INTERVENTION REQUIRED: $($decision.detail)"
        } elseif ($decision.decision -eq 'skip_original_intact') {
            $launcherAction = 'skipped_original_intact'
        } elseif ($decision.decision -eq 'skip_already_absent') {
            $launcherAction = 'skipped_already_absent'
        } elseif ($decision.decision -eq 'restore_from_backup') {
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
        } elseif ($decision.decision -eq 'remove_new_launcher') {
            if (Test-Path -LiteralPath $targetLauncher) {
                Remove-Item -LiteralPath $targetLauncher -Force
            }
            if (Test-Path -LiteralPath $targetLauncher) {
                throw "Failed to remove newly installed launcher during rollback: $targetLauncher"
            }
            $launcherAction = 'removed_newly_installed_launcher'
        }
    }

    $scriptActions = [ordered]@{}
    for ($i = $validatedScripts.Count - 1; $i -ge 0; $i--) {
        $s = $validatedScripts[$i]
        if ($s.mutationState -eq 'not_attempted') {
            $scriptActions[$s.name] = 'skipped_not_modified'
            continue
        }
        $sDecision = Resolve-ManualLauncherRollbackDecision `
            -LauncherPath $s.targetPath `
            -ExistedBefore $true `
            -OriginalSha256 $s.backupSha256 `
            -ApprovedSha256 $s.approvedSha256 `
            -MutationState $s.mutationState

        if ($sDecision.decision -eq 'manual_intervention_required') {
            throw "MANUAL INTERVENTION REQUIRED ($($s.name)): $($sDecision.detail)"
        } elseif ($sDecision.decision -eq 'skip_original_intact') {
            $scriptActions[$s.name] = 'skipped_original_intact'
        } elseif ($sDecision.decision -eq 'restore_from_backup') {
            Copy-Item -LiteralPath $s.backupPath -Destination $s.targetPath -Force
            if (-not $SkipAclLock.IsPresent) {
                & icacls $s.targetPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${RunnerAccount}:(RX)" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls failed restoring ACL on $($s.targetPath)" }
            }
            $sRestoredSha = (Get-FileHash -LiteralPath $s.targetPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($sRestoredSha -ne $s.backupSha256) {
                throw "Restored script SHA-256 verification failed for $($s.name) ($sRestoredSha != $($s.backupSha256))"
            }
            $scriptActions[$s.name] = "restored:$sRestoredSha"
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
        launcherMutationState = $launcherMutationState
        launcherModified      = $launcherModified
        taskModified          = $taskModified
        launcherPath          = $targetLauncher
        launcherAction        = $launcherAction
        scriptActions         = $scriptActions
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

Write-Output "OK  Rollback complete: launcherExistedBefore=$($res.launcherExistedBefore) launcherMutationState=$($res.launcherMutationState) launcherModified=$($res.launcherModified) launcherAction=$($res.launcherAction) taskModified=$($res.taskModified) taskAction=$($res.taskAction) task=$TaskName (Disabled)"
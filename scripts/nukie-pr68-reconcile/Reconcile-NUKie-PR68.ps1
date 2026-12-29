<#
.SYNOPSIS
Coordinated NUKie PR #68 launcher & scheduled-task reconciliation script (MR02 / #311).

.DESCRIPTION
Reconciles C:\opt\rblvnt-release-runner\disabled.cjs and scheduled task RBLVNT-Disabled-Runner
against merged PR #68 (1ef66ec64bf97523c0456a1264c0e51626180a46):
- Verifies pinned Node 24 Authenticode signature and version.
- Independently verifies all 7 staged .mjs script SHA-256 pins + 6-file manifest hash.
- Verifies protected RELEASE_LAB_AUDIT_TOKEN_FILE ACLs (rblvnt-runner Read-only, zero Write/Modify).
- Backs up existing disabled.cjs and full RBLVNT-Disabled-Runner task XML before any change.
- Atomically stages new disabled.cjs (with read-only ACLs) and updates ONLY the task Arguments
  from disabled.js -> disabled.cjs while preserving rblvnt-runner, S4U, LeastPrivilege, and Disabled state.
- Validates post-update XML + --check-config; automatically rolls back on any failure.
- Supports -DryRun for strictly read-only inspection before applying.
#>
[CmdletBinding()]
param(
    [string]$SourceLauncherPath = (Join-Path $PSScriptRoot 'disabled.cjs'),
    [string]$ExpectedLauncherSha256 = '',
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$CodeRoot      = 'C:\opt\rblvnt-release-runner'
$ScriptsDir    = Join-Path $CodeRoot 'scripts'
$LauncherPath  = Join-Path $CodeRoot 'disabled.cjs'
$NodeExe       = 'C:\Program Files\RBLVNT-Node24\node.exe'
$StateDbPath   = 'C:\ProgramData\rblvnt-release-runner\state.sqlite'
$AuditTokenPath = 'C:\ProgramData\rblvnt-release-runner\secrets\lab-audit-token.txt'
$TaskName      = 'RBLVNT-Disabled-Runner'
$ExpectedUser  = 'rblvnt-runner'

$ExpectedCommit   = '1ef66ec64bf97523c0456a1264c0e51626180a46'
$ExpectedManifest = '077530f7890f510210eddc5b4f3fc1ea5733c18b7366bc1459fe63d006b85bd1'
$ExpectedPins = [ordered]@{
    'release-dispatcher.mjs'      = 'eaeeb407e98009d40029c1628fcd35e937c0a538d5b4f5ecc2fc784b3c08b91d'
    'release-identities.mjs'      = '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'
    'release-credentials.mjs'     = 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'
    'release-adapters.mjs'        = 'fe112695743ea750ddbb7d434b972d8e3396ab2ab4eb7fda144e443e38f446db'
    'release-runner.mjs'          = 'f9e7b610619864425f2c8a7e84678f70024dff465cb604fb0378e769a9f057c8'
    'release-bootstrap-specs.mjs' = 'd5c19030c5c41bebf0e309715b3a13db5c2c50329c40955bbec1d99ed3905433'
    'release-runner-cli.mjs'      = 'a20a829a52eea9370678c6b495198724316819d24356880acd303523f7153f04'
}

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Must run elevated as Administrator.'
    }
}

function Assert-AuditTokenAclReadOnlyForRunner {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Protected audit token file missing: $Path"
    }
    $len = (Get-Item -LiteralPath $Path).Length
    if ($len -lt 40 -or $len -gt 256) {
        throw "Unexpected audit token file size ($len bytes) at $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) {
        throw "ACL inheritance is NOT disabled on $Path"
    }
    $runnerCanRead = $false
    $allowedAccounts = @('BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', "$env:COMPUTERNAME\$ExpectedUser", $ExpectedUser)
    foreach ($rule in $acl.Access) {
        $acct = $rule.IdentityReference.Value
        if ($allowedAccounts -notcontains $acct) {
            throw "Unexpected ACL principal '$acct' on $Path"
        }
        if ($acct -eq $ExpectedUser -or $acct -eq "$env:COMPUTERNAME\$ExpectedUser") {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            $rights = [int]$rule.FileSystemRights
            # Pure mutation/admin bits only (excludes composite Modify/FullControl which include Read bits)
            $writeMask = [int]([Security.AccessControl.FileSystemRights]::Write -bor
                               [Security.AccessControl.FileSystemRights]::Delete -bor
                               [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
                               [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
                               [Security.AccessControl.FileSystemRights]::TakeOwnership)
            if (($rights -band $writeMask) -ne 0) {
                throw "Security violation: $ExpectedUser has write/modify rights ($($rule.FileSystemRights)) on $Path"
            }
            if (($rights -band [int][Security.AccessControl.FileSystemRights]::Read) -ne 0) {
                $runnerCanRead = $true
            }
        }
    }
    if (-not $runnerCanRead) {
        throw "ACL violation: $ExpectedUser does not have Read permission on $Path"
    }
    Write-Output "OK  Audit token ACL verified: $ExpectedUser has Read-only (zero write/modify); file size=$len bytes (contents never read)"
}

Assert-Admin

Write-Output "=== Phase 1: Read-Only Pre-Flight Verification (PR #68 @ $ExpectedCommit) ==="

# 1. Verify Node 24 binary & Authenticode signature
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
Write-Output "OK  Node runtime: $NodeExe $nodeVer (Signature=$($sig.Status), Subject=$($sig.SignerCertificate.Subject))"

# 2. Verify all 7 staged .mjs files + 6-file manifest hash
foreach ($name in $ExpectedPins.Keys) {
    $fp = Join-Path $ScriptsDir $name
    if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
        throw "Missing staged script: $fp"
    }
    $actual = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedPins[$name]) {
        throw "Hash mismatch on $name (expected $($ExpectedPins[$name]), got $actual)"
    }
}
$env:RELEASE_TRUSTED_CODE_ROOT = $CodeRoot
$manifestOut = (& $NodeExe (Join-Path $ScriptsDir 'release-runner-cli.mjs') --print-manifest) | ConvertFrom-Json
Remove-Item Env:RELEASE_TRUSTED_CODE_ROOT -ErrorAction SilentlyContinue
if ($manifestOut.manifestSha256 -ne $ExpectedManifest) {
    throw "Manifest6 mismatch (expected $ExpectedManifest, got $($manifestOut.manifestSha256))"
}
Write-Output "OK  All 7 .mjs script SHA-256 pins + Manifest6 ($ExpectedManifest) verified"

# 3. Verify staged source disabled.cjs exists (and optional expected SHA-256)
if (-not (Test-Path -LiteralPath $SourceLauncherPath -PathType Leaf)) {
    throw "Source launcher missing: $SourceLauncherPath"
}
$sourceLauncherHash = (Get-FileHash -LiteralPath $SourceLauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($ExpectedLauncherSha256 -and ($sourceLauncherHash -ne $ExpectedLauncherSha256.ToLowerInvariant())) {
    throw "Source launcher SHA-256 mismatch (expected $ExpectedLauncherSha256, got $sourceLauncherHash)"
}
Write-Output "OK  Source launcher verified: $SourceLauncherPath (SHA256=$sourceLauncherHash)"

# 4. Verify protected audit token ACLs (read-only for rblvnt-runner, never reading token bytes)
Assert-AuditTokenAclReadOnlyForRunner -Path $AuditTokenPath

# 5. Verify existing scheduled task state & security properties
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
$taskXmlBefore = Export-ScheduledTask -TaskName $TaskName
[xml]$xmlDoc = $taskXmlBefore
if ($task.State -eq 'Running') {
    throw "Refusing update: $TaskName is currently Running."
}
if ($xmlDoc.Task.Settings.Enabled -ne 'false') {
    throw "Refusing update: $TaskName is NOT disabled (Settings.Enabled=$($xmlDoc.Task.Settings.Enabled))."
}
$principalUser = $xmlDoc.Task.Principals.Principal.UserId
$logonType     = $xmlDoc.Task.Principals.Principal.LogonType
$runLevel      = $xmlDoc.Task.Principals.Principal.RunLevel
if ($principalUser -notmatch "(^|\\)$ExpectedUser$") {
    throw "Unexpected task principal UserId: $principalUser"
}
if ($logonType -ne 'S4U' -or $runLevel -ne 'LeastPrivilege') {
    throw "Unexpected task security posture: LogonType=$logonType RunLevel=$runLevel"
}
$origCommand = $xmlDoc.Task.Actions.Exec.Command
$origArgs    = $xmlDoc.Task.Actions.Exec.Arguments
$origWorkDir = $xmlDoc.Task.Actions.Exec.WorkingDirectory
Write-Output "OK  Task $TaskName pre-flight: Enabled=false User=$principalUser LogonType=$logonType RunLevel=$runLevel"
Write-Output "    Current Command : $origCommand"
Write-Output "    Current Args    : $origArgs"
Write-Output "    Current WorkDir : $origWorkDir"

if ($origWorkDir -and (-not (Test-Path -LiteralPath $origWorkDir -PathType Container))) {
    Write-Output "WARN Current WorkingDirectory does not exist on disk: $origWorkDir (will keep if present or use $CodeRoot only if missing)"
}

if ($DryRun.IsPresent) {
    Write-Output "=== DRY RUN COMPLETE — Zero files or scheduled tasks were modified ==="
    exit 0
}

Write-Output "=== Phase 2: Atomic Backup ==="
$ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
$BackupDir = Join-Path $CodeRoot "backup-launcher-pr68-$ts"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$hadExistingLauncher = Test-Path -LiteralPath $LauncherPath -PathType Leaf
$backupLauncherPath  = Join-Path $BackupDir 'disabled.cjs.bak'
$backupTaskXmlPath   = Join-Path $BackupDir 'RBLVNT-Disabled-Runner.xml'

if ($hadExistingLauncher) {
    Copy-Item -LiteralPath $LauncherPath -Destination $backupLauncherPath -Force
    $oldHash = (Get-FileHash -LiteralPath $backupLauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output "OK  Backed up existing disabled.cjs -> $backupLauncherPath (SHA256=$oldHash)"
}
[System.IO.File]::WriteAllText($backupTaskXmlPath, $taskXmlBefore, $utf8NoBom)
Write-Output "OK  Backed up task XML -> $backupTaskXmlPath"

Write-Output "=== Phase 3: Coordinated Update + Validation (Auto-Rollback on Error) ==="
try {
    # 1. Stage & install new disabled.cjs atomically
    $stagedPath = "$LauncherPath.staging.$ts"
    $launcherBytes = [System.IO.File]::ReadAllBytes($SourceLauncherPath)
    [System.IO.File]::WriteAllBytes($stagedPath, $launcherBytes)
    if ($hadExistingLauncher) {
        [System.IO.File]::Replace($stagedPath, $LauncherPath, "$LauncherPath.prev.$ts")
        Remove-Item -LiteralPath "$LauncherPath.prev.$ts" -Force -ErrorAction SilentlyContinue
    } else {
        [System.IO.File]::Move($stagedPath, $LauncherPath)
    }

    # Lock launcher ACL read-only for rblvnt-runner
    & icacls $LauncherPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${ExpectedUser}:(RX)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $LauncherPath" }

    $installedHash = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($installedHash -ne $sourceLauncherHash) {
        throw "Installed launcher SHA-256 mismatch ($installedHash != $sourceLauncherHash)"
    }
    Write-Output "OK  Installed $LauncherPath (SHA256=$installedHash)"

    # 2. Update ONLY the task Exec Arguments (disabled.js -> disabled.cjs), preserving S4U, LeastPrivilege, UserId, Disabled
    [xml]$updatedXml = $taskXmlBefore
    $newArgs = "`"$LauncherPath`" `"$StateDbPath`""
    $updatedXml.Task.Actions.Exec.Command   = $NodeExe
    $updatedXml.Task.Actions.Exec.Arguments = $newArgs
    $updatedXml.Task.Settings.Enabled       = 'false'
    if ($origWorkDir -and (-not (Test-Path -LiteralPath $origWorkDir -PathType Container))) {
        $updatedXml.Task.Actions.Exec.WorkingDirectory = $CodeRoot
    }

    $updatedXmlText = $updatedXml.OuterXml
    # Safety check: never allow inline secret tokens in scheduled task XML
    if ($updatedXmlText -match 'RELEASE_LAB_AUDIT_TOKEN\s*=|RELEASE_CLOUDFLARE_|PRIVATE_KEY|Bearer\s') {
        throw 'Security guard triggered: secret-like string detected in scheduled task XML'
    }

    Register-ScheduledTask -TaskName $TaskName -Xml $updatedXmlText -Force | Out-Null
    Disable-ScheduledTask -TaskName $TaskName | Out-Null

    # 3. Post-Update Verification
    $verifyXml = Export-ScheduledTask -TaskName $TaskName
    [xml]$vDoc = $verifyXml
    if ($vDoc.Task.Settings.Enabled -ne 'false') { throw 'Post-check failed: Task is not disabled!' }
    if ($vDoc.Task.Principals.Principal.LogonType -ne 'S4U') { throw 'Post-check failed: LogonType != S4U' }
    if ($vDoc.Task.Principals.Principal.RunLevel -ne 'LeastPrivilege') { throw 'Post-check failed: RunLevel != LeastPrivilege' }
    if ($vDoc.Task.Principals.Principal.UserId -notmatch "(^|\\)$ExpectedUser$") { throw 'Post-check failed: UserId mismatch' }
    if ($vDoc.Task.Actions.Exec.Arguments -notlike '*disabled.cjs*') { throw 'Post-check failed: Arguments do not reference disabled.cjs' }

    # Run launcher --check-config (verifies all 7 pins, Manifest6, R_OK on audit token file, and disabled=false)
    $checkJson = (& $NodeExe $LauncherPath $StateDbPath --check-config) | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "Launcher --check-config failed (exit $LASTEXITCODE): $checkJson"
    }
    $checkObj = $checkJson.Trim() | ConvertFrom-Json
    if (-not ($checkObj.ok -eq $true -and $checkObj.enabled -eq $false -and $checkObj.durableState -eq $true -and $checkObj.providersConfigured -eq $false)) {
        throw "Unexpected --check-config output: $checkJson"
    }

    Write-Output "OK  Post-update validation PASSED:"
    Write-Output "    Task State   : Disabled (S4U / LeastPrivilege / $ExpectedUser)"
    Write-Output "    Task Args    : $($vDoc.Task.Actions.Exec.Arguments)"
    Write-Output "    Check-Config : $($checkJson.Trim())"
    Write-Output "    Backup Dir   : $BackupDir"
    Write-Output "=== RECONCILIATION COMPLETE — Runner remains DISABLED (#420 HOLD intact) ==="
} catch {
    Write-Warning "Update or validation FAILED: $($_.Exception.Message)"
    Write-Warning "Executing AUTOMATIC ROLLBACK from $BackupDir ..."
    try {
        if ($hadExistingLauncher -and (Test-Path -LiteralPath $backupLauncherPath)) {
            Copy-Item -LiteralPath $backupLauncherPath -Destination $LauncherPath -Force
            & icacls $LauncherPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${ExpectedUser}:(RX)" | Out-Null
        }
        if (Test-Path -LiteralPath $backupTaskXmlPath) {
            $origXmlRestore = [System.IO.File]::ReadAllText($backupTaskXmlPath, $utf8NoBom)
            Register-ScheduledTask -TaskName $TaskName -Xml $origXmlRestore -Force | Out-Null
            Disable-ScheduledTask -TaskName $TaskName | Out-Null
        }
        Write-Warning 'AUTOMATIC ROLLBACK SUCCEEDED. Original disabled.cjs and task XML restored; task remains disabled.'
    } catch {
        Write-Error "AUTOMATIC ROLLBACK ENCOUNTERED AN ERROR: $($_.Exception.Message). Manual backup preserved at $BackupDir"
    }
    throw
}

<#
.SYNOPSIS
Coordinated NUKie PR #68 launcher & scheduled-task reconciliation script (MR02 / #311).

.DESCRIPTION
Reconciles C:\opt\rblvnt-release-runner\disabled.cjs and scheduled task RBLVNT-Disabled-Runner
against merged PR #68 (1ef66ec64bf97523c0456a1264c0e51626180a46):
- Requires a valid, independently approved 64-hex -ExpectedLauncherSha256 before installation.
- Verifies pinned Node 24 Authenticode signature and version (v24.x).
- Independently verifies all 7 staged .mjs script SHA-256 pins + 6-file manifest hash.
- Enforces strict protected ACL verification on RELEASE_LAB_AUDIT_TOKEN_FILE:
  protected inheritance, approved principals only, no Deny rules, complete Read permissions
  for rblvnt-runner, and zero mutation/admin permissions.
- Records explicit prior existence in backup-manifest.json alongside disabled.cjs.bak (if present)
  and RBLVNT-Disabled-Runner.xml before mutating anything.
- Atomically installs disabled.cjs (with read-only RX ACL) and updates ONLY task Arguments
  from disabled.js -> disabled.cjs while preserving rblvnt-runner, S4U, LeastPrivilege, and Disabled.
- Validates post-update XML + --check-config; automatically rolls back to exact prior state
  (including removing newly installed disabled.cjs when none previously existed) on any failure.
- Supports -DryRun for strictly read-only inspection before applying.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExpectedLauncherSha256,
    [string]$SourceLauncherPath = '',
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($SourceLauncherPath)) {
    $scriptBaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $SourceLauncherPath = Join-Path $scriptBaseDir 'disabled.cjs'
}

$CodeRoot       = 'C:\opt\rblvnt-release-runner'
$ScriptsDir     = Join-Path $CodeRoot 'scripts'
$LauncherPath   = Join-Path $CodeRoot 'disabled.cjs'
$NodeExe        = 'C:\Program Files\RBLVNT-Node24\node.exe'
$StateDbPath    = 'C:\ProgramData\rblvnt-release-runner\state.sqlite'
$AuditTokenPath = 'C:\ProgramData\rblvnt-release-runner\secrets\lab-audit-token.txt'
$TaskName       = 'RBLVNT-Disabled-Runner'
$ExpectedUser   = 'rblvnt-runner'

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

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Must run elevated as Administrator.'
    }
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

function Resolve-IdentityToSid {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Identity,
        [scriptblock]$ResolveSid = $null
    )
    $trimmed = if ($null -ne $Identity) { $Identity.Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw 'Task principal validation failed: principal identity is empty or missing.'
    }
    if ($null -ne $ResolveSid) {
        $resolved = & $ResolveSid $trimmed
        if ($null -eq $resolved -or -not ($resolved -is [string]) -or ($resolved.Trim() -notmatch '^S-1-[0-9-]+$')) {
            throw "Task principal validation failed: identity '$trimmed' could not be resolved to a valid SID."
        }
        return $resolved.Trim().ToUpperInvariant()
    }
    if ($trimmed -match '^S-1-[0-9-]+$') {
        try {
            $sidObj = New-Object System.Security.Principal.SecurityIdentifier($trimmed)
            $ntAcct = $sidObj.Translate([System.Security.Principal.NTAccount])
            if ($null -eq $ntAcct -or [string]::IsNullOrWhiteSpace($ntAcct.Value)) {
                throw "SID '$trimmed' did not translate to a Windows account."
            }
            $roundTrip = $ntAcct.Translate([System.Security.Principal.SecurityIdentifier])
            if ($null -eq $roundTrip -or ($roundTrip.Value -cne $sidObj.Value)) {
                throw "SID '$trimmed' failed reverse-to-forward identity round-trip verification."
            }
            return $sidObj.Value.ToUpperInvariant()
        } catch {
            throw "Task principal validation failed: unknown or unresolvable SID '$trimmed' ($($_.Exception.Message))."
        }
    }
    try {
        $candidate = if ($trimmed -match '\\') { $trimmed } else { "$env:COMPUTERNAME\$trimmed" }
        $ntObj = New-Object System.Security.Principal.NTAccount($candidate)
        $sidObj = $ntObj.Translate([System.Security.Principal.SecurityIdentifier])
        if ($null -eq $sidObj -or [string]::IsNullOrWhiteSpace($sidObj.Value)) {
            throw "Account '$candidate' did not translate to a SID."
        }
        return $sidObj.Value.ToUpperInvariant()
    } catch {
        throw "Task principal validation failed: unknown or unresolvable Windows account '$trimmed' ($($_.Exception.Message))."
    }
}

function Assert-LeastPrivilegeRunLevel {
    param(
        [Parameter(Mandatory = $true)]
        [System.Xml.XmlElement]$PrincipalNode,
        [string]$LiveRunLevel = ''
    )
    $xmlNodes = @($PrincipalNode.SelectNodes("*[local-name()='RunLevel']"))
    if ($xmlNodes.Count -gt 1) {
        throw "Task principal validation failed: expected at most 1 <RunLevel> element, found $($xmlNodes.Count)."
    }

    $xmlState = 'Omitted'
    $xmlRaw = $null
    if ($xmlNodes.Count -eq 1) {
        $xmlRaw = [string]$xmlNodes[0].InnerText
        if ($xmlRaw -ceq 'LeastPrivilege' -or $xmlRaw -ceq 'Limited') {
            $xmlState = 'Limited'
        } else {
            throw "Task principal validation failed: XML RunLevel='$xmlRaw' is elevated, unknown, or invalid (expected 'LeastPrivilege' or omitted with live 'Limited')."
        }
    }

    $liveTrimmed = if ($null -ne $LiveRunLevel) { $LiveRunLevel.Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($liveTrimmed)) {
        if ($xmlState -eq 'Omitted') {
            throw 'Task principal validation failed: XML omits optional <RunLevel> and live ScheduledTask Principal.RunLevel is missing/unverifiable (expected Limited).'
        }
        throw 'Task principal validation failed: live ScheduledTask Principal.RunLevel is missing/unverifiable (expected Limited).'
    }
    if ($liveTrimmed -cne 'Limited' -and $liveTrimmed -cne 'LeastPrivilege') {
        throw "Task principal validation failed: live ScheduledTask Principal.RunLevel='$liveTrimmed' is elevated, conflicting, or unknown (expected 'Limited' / 'LeastPrivilege')."
    }

    return [pscustomobject]@{
        ok           = $true
        xmlRunLevel  = if ($xmlState -eq 'Omitted') { 'Omitted' } else { $xmlRaw }
        liveRunLevel = $liveTrimmed
        effective    = if ($xmlState -eq 'Omitted') { 'LeastPrivilege (omitted XML; live Limited)' } else { 'LeastPrivilege (XML+live confirmed)' }
    }
}

function Assert-ExpectedTaskPrincipal {
    param(
        [Parameter(Mandatory = $true)]
        [System.Xml.XmlElement]$PrincipalNode,
        [AllowEmptyString()]
        [string]$LiveUserId = '',
        [AllowEmptyString()]
        [string]$LiveLogonType = '',
        [AllowEmptyString()]
        [string]$LiveRunLevel = '',
        [string]$ExpectedUser = 'rblvnt-runner',
        [scriptblock]$ResolveSid = $null
    )
    $userNodes  = @($PrincipalNode.SelectNodes("*[local-name()='UserId']"))
    $logonNodes = @($PrincipalNode.SelectNodes("*[local-name()='LogonType']"))
    if ($userNodes.Count -ne 1) {
        throw "Task principal validation failed: expected exactly 1 <UserId> element, found $($userNodes.Count)."
    }
    if ($logonNodes.Count -ne 1) {
        throw "Task principal validation failed: expected exactly 1 <LogonType> element, found $($logonNodes.Count)."
    }
    $xmlUserId    = [string]$userNodes[0].InnerText
    $xmlLogonType = [string]$logonNodes[0].InnerText

    $expectedSid = Resolve-IdentityToSid -Identity $ExpectedUser -ResolveSid $ResolveSid
    $xmlSid      = Resolve-IdentityToSid -Identity $xmlUserId -ResolveSid $ResolveSid
    if ($xmlSid -cne $expectedSid) {
        throw "Task principal validation failed: XML UserId '$xmlUserId' (SID $xmlSid) does not match expected runner '$ExpectedUser' (SID $expectedSid)."
    }
    $liveSid = Resolve-IdentityToSid -Identity $LiveUserId -ResolveSid $ResolveSid
    if ($liveSid -cne $expectedSid) {
        throw "Task principal validation failed: live Principal.UserId '$LiveUserId' (SID $liveSid) does not match expected runner '$ExpectedUser' (SID $expectedSid)."
    }

    if ($xmlLogonType -cne 'S4U') {
        throw "Task principal validation failed: XML LogonType='$xmlLogonType' (expected 'S4U')."
    }
    $liveLogonTrimmed = if ($null -ne $LiveLogonType) { $LiveLogonType.Trim() } else { '' }
    if ($liveLogonTrimmed -cne 'S4U') {
        throw "Task principal validation failed: live Principal.LogonType='$liveLogonTrimmed' (expected 'S4U')."
    }

    $runLevelCheck = Assert-LeastPrivilegeRunLevel -PrincipalNode $PrincipalNode -LiveRunLevel $LiveRunLevel

    return [pscustomobject]@{
        ok           = $true
        expectedSid  = $expectedSid
        xmlUserId    = $xmlUserId
        liveUserId   = $LiveUserId.Trim()
        logonType    = 'S4U'
        runLevel     = $runLevelCheck.effective
        xmlRunLevel  = $runLevelCheck.xmlRunLevel
        liveRunLevel = $runLevelCheck.liveRunLevel
    }
}

function Assert-ExactDisabledRunnerTaskXml {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TaskXml,
        [string]$TaskState = '',
        [AllowEmptyString()]
        [string]$TaskUserId = '',
        [AllowEmptyString()]
        [string]$TaskLogonType = '',
        [AllowEmptyString()]
        [string]$TaskRunLevel = '',
        [string]$ExpectedNodeExe = 'C:\Program Files\RBLVNT-Node24\node.exe',
        [string]$ExpectedLauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs',
        [string]$ExpectedStateDbPath = 'C:\ProgramData\rblvnt-release-runner\state.sqlite',
        [string]$ExpectedUser = 'rblvnt-runner',
        [scriptblock]$ResolveSid = $null
    )
    if ([string]::IsNullOrWhiteSpace($TaskXml)) {
        throw 'Task XML validation failed: XML is empty.'
    }
    if ($TaskXml -match 'RELEASE_LAB_AUDIT_TOKEN\s*=|RELEASE_CLOUDFLARE_|PRIVATE_KEY|Bearer\s') {
        throw 'Security guard triggered: inline secret-like string detected in scheduled task XML.'
    }
    if (-not [string]::IsNullOrWhiteSpace($TaskState) -and ($TaskState -cne 'Disabled')) {
        throw "Task state validation failed: State='$TaskState' (expected 'Disabled')."
    }

    [xml]$doc = $TaskXml
    if ($null -eq $doc.Task) {
        throw 'Task XML validation failed: missing root <Task> element.'
    }

    $settingsNode = $doc.Task.SelectSingleNode("*[local-name()='Settings']")
    $enabledNode  = if ($null -ne $settingsNode) { $settingsNode.SelectSingleNode("*[local-name()='Enabled']") } else { $null }
    $enabled      = if ($null -ne $enabledNode) { [string]$enabledNode.InnerText } else { '' }
    if ($enabled -cne 'false') {
        throw "Task disabled-state validation failed: Settings.Enabled='$enabled' (expected 'false')."
    }

    $principalsNode = $doc.Task.SelectSingleNode("*[local-name()='Principals']")
    if ($null -eq $principalsNode) {
        throw 'Task XML validation failed: missing <Principals>.'
    }
    $principalNodes = @($principalsNode.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
    if ($principalNodes.Count -ne 1 -or $principalNodes[0].LocalName -cne 'Principal') {
        throw "Task principal validation failed: expected exactly 1 <Principal> element, found $($principalNodes.Count)."
    }
    $principalCheck = Assert-ExpectedTaskPrincipal `
        -PrincipalNode $principalNodes[0] `
        -LiveUserId $TaskUserId `
        -LiveLogonType $TaskLogonType `
        -LiveRunLevel $TaskRunLevel `
        -ExpectedUser $ExpectedUser `
        -ResolveSid $ResolveSid

    $actionsNode = $doc.Task.SelectSingleNode("*[local-name()='Actions']")
    if ($null -eq $actionsNode) {
        throw 'Task XML validation failed: missing <Actions>.'
    }
    $actionNodes = @($actionsNode.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
    if ($actionNodes.Count -ne 1) {
        throw "Task action validation failed: expected exactly 1 action, found $($actionNodes.Count)."
    }
    if ($actionNodes[0].LocalName -cne 'Exec') {
        throw "Task action validation failed: expected single <Exec> action, found <$($actionNodes[0].LocalName)>."
    }

    $execNode = $actionNodes[0]
    $cmdNodes  = @($execNode.SelectNodes("*[local-name()='Command']"))
    $argsNodes = @($execNode.SelectNodes("*[local-name()='Arguments']"))
    if ($cmdNodes.Count -ne 1) {
        throw "Task executable validation failed: expected exactly 1 <Command>, found $($cmdNodes.Count)."
    }
    if ($argsNodes.Count -ne 1) {
        throw "Task arguments validation failed: expected exactly 1 <Arguments>, found $($argsNodes.Count)."
    }
    $cmd  = [string]$cmdNodes[0].InnerText
    $args = [string]$argsNodes[0].InnerText

    $expectedQuotedNode = "`"$ExpectedNodeExe`""
    if ($cmd -ine $ExpectedNodeExe -and $cmd -ine $expectedQuotedNode) {
        throw "Task executable validation failed: Command='$cmd' (expected exact '$ExpectedNodeExe')."
    }

    $expectedQuotedArgs   = "`"$ExpectedLauncherPath`" `"$ExpectedStateDbPath`""
    $expectedUnquotedArgs = "$ExpectedLauncherPath $ExpectedStateDbPath"
    if ($args -ine $expectedQuotedArgs -and $args -ine $expectedUnquotedArgs) {
        throw "Task arguments validation failed: Arguments='$args' (expected exact '$expectedQuotedArgs')."
    }

    return [pscustomobject]@{
        ok           = $true
        enabled      = $false
        userId       = $principalCheck.liveUserId
        principalSid = $principalCheck.expectedSid
        logonType    = $principalCheck.logonType
        runLevel     = $principalCheck.runLevel
        xmlRunLevel  = $principalCheck.xmlRunLevel
        liveRunLevel = $principalCheck.liveRunLevel
        actionCount  = 1
        command      = $cmd
        arguments    = $args
    }
}

function Restore-LauncherFromBackupState {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LauncherPath,
        [Parameter(Mandatory = $true)]
        [bool]$ExistedBefore,
        [string]$BackupLauncherPath = '',
        [string]$ExpectedBackupSha256 = '',
        [string]$RunnerAccount = 'rblvnt-runner',
        [switch]$SkipAclLock
    )
    if ($ExistedBefore) {
        if ([string]::IsNullOrWhiteSpace($BackupLauncherPath) -or -not (Test-Path -LiteralPath $BackupLauncherPath -PathType Leaf)) {
            throw "Cannot restore prior launcher: backup file missing ($BackupLauncherPath)"
        }
        $bakHash = (Get-FileHash -LiteralPath $BackupLauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ExpectedBackupSha256 -and ($bakHash -ne $ExpectedBackupSha256.ToLowerInvariant())) {
            throw "Backup launcher SHA-256 mismatch (expected $ExpectedBackupSha256, got $bakHash)"
        }
        Copy-Item -LiteralPath $BackupLauncherPath -Destination $LauncherPath -Force
        if (-not $SkipAclLock.IsPresent) {
            & icacls $LauncherPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${RunnerAccount}:(RX)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed restoring ACL on $LauncherPath" }
        }
        $restoredHash = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($restoredHash -ne $bakHash) {
            throw "Restored launcher SHA-256 verification failed ($restoredHash != $bakHash)"
        }
        return [pscustomobject]@{ action = 'restored'; path = $LauncherPath; sha256 = $restoredHash }
    } else {
        if (Test-Path -LiteralPath $LauncherPath) {
            Remove-Item -LiteralPath $LauncherPath -Force
        }
        if (Test-Path -LiteralPath $LauncherPath) {
            throw "Failed to remove newly installed launcher during rollback: $LauncherPath"
        }
        return [pscustomobject]@{ action = 'removed_new'; path = $LauncherPath; sha256 = $null }
    }
}

# Validate mandatory approved launcher hash immediately (before any host checks)
$ApprovedLauncherSha256 = Assert-ValidSha256 -Value $ExpectedLauncherSha256 -Name 'ExpectedLauncherSha256'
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

# 3. Verify staged source disabled.cjs against MANDATORY approved SHA-256
if (-not (Test-Path -LiteralPath $SourceLauncherPath -PathType Leaf)) {
    throw "Source launcher missing: $SourceLauncherPath"
}
$sourceLauncherHash = (Get-FileHash -LiteralPath $SourceLauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($sourceLauncherHash -ne $ApprovedLauncherSha256) {
    throw "Source launcher SHA-256 mismatch (expected $ApprovedLauncherSha256, got $sourceLauncherHash)"
}
Write-Output "OK  Source launcher integrity verified: $SourceLauncherPath (SHA256=$sourceLauncherHash)"

# 4. Verify protected audit token ACLs (protected inheritance, approved principals, no Deny, Read-only for rblvnt-runner)
$aclResult = Assert-ProtectedAuditTokenAcl -Path $AuditTokenPath -RunnerAccount $ExpectedUser
Write-Output "OK  Audit token ACL verified: protected=$($aclResult.protected), $ExpectedUser Read-only (zero Deny/Write/Modify); size=$($aclResult.sizeBytes) bytes (contents never read)"

# 5. Verify existing scheduled task state & security properties (StrictMode-safe with live Principal.RunLevel check)
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
$taskXmlBefore = Export-ScheduledTask -TaskName $TaskName
[xml]$xmlDoc = $taskXmlBefore
if ($task.State -eq 'Running') {
    throw "Refusing update: $TaskName is currently Running."
}
if ($task.State.ToString() -cne 'Disabled') {
    throw "Refusing update: $TaskName State is '$($task.State)' (expected Disabled)."
}
$preSettingsNode = $xmlDoc.Task.SelectSingleNode("*[local-name()='Settings']")
$preEnabledNode  = if ($null -ne $preSettingsNode) { $preSettingsNode.SelectSingleNode("*[local-name()='Enabled']") } else { $null }
$preEnabled      = if ($null -ne $preEnabledNode) { [string]$preEnabledNode.InnerText } else { '' }
if ($preEnabled -cne 'false') {
    throw "Refusing update: $TaskName is NOT disabled (Settings.Enabled='$preEnabled')."
}
$prePrincipalsNode = $xmlDoc.Task.SelectSingleNode("*[local-name()='Principals']")
$prePrincipalNodes = @(if ($null -ne $prePrincipalsNode) {
    $prePrincipalsNode.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element }
})
if ($prePrincipalNodes.Count -ne 1 -or $prePrincipalNodes[0].LocalName -cne 'Principal') {
    throw "Refusing update: $TaskName must have exactly 1 <Principal> element (found $($prePrincipalNodes.Count))."
}
$prePrincipalNode = $prePrincipalNodes[0]
$liveUserId       = if ($null -ne $task.Principal -and $null -ne $task.Principal.PSObject.Properties['UserId'] -and $null -ne $task.Principal.UserId) {
    [string]$task.Principal.UserId
} else { '' }
$liveLogonType    = if ($null -ne $task.Principal -and $null -ne $task.Principal.PSObject.Properties['LogonType'] -and $null -ne $task.Principal.LogonType) {
    [string]$task.Principal.LogonType
} else { '' }
$liveRunLevel     = if ($null -ne $task.Principal -and $null -ne $task.Principal.PSObject.Properties['RunLevel'] -and $null -ne $task.Principal.RunLevel) {
    [string]$task.Principal.RunLevel
} else { '' }
$prePrincipalCheck = Assert-ExpectedTaskPrincipal `
    -PrincipalNode $prePrincipalNode `
    -LiveUserId $liveUserId `
    -LiveLogonType $liveLogonType `
    -LiveRunLevel $liveRunLevel `
    -ExpectedUser $ExpectedUser
$preActionsNode = $xmlDoc.Task.SelectSingleNode("*[local-name()='Actions']")
$preActionNodes = @(if ($null -ne $preActionsNode) {
    $preActionsNode.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element }
})
if ($preActionNodes.Count -ne 1 -or $preActionNodes[0].LocalName -cne 'Exec') {
    throw "Refusing update: $TaskName must have exactly 1 <Exec> action before reconciliation (found $($preActionNodes.Count))."
}
$preExecNode    = $preActionNodes[0]
$preCmdNode     = $preExecNode.SelectSingleNode("*[local-name()='Command']")
$preArgsNode    = $preExecNode.SelectSingleNode("*[local-name()='Arguments']")
$preWorkDirNode = $preExecNode.SelectSingleNode("*[local-name()='WorkingDirectory']")
$origCommand    = if ($null -ne $preCmdNode) { [string]$preCmdNode.InnerText } else { '' }
$origArgs       = if ($null -ne $preArgsNode) { [string]$preArgsNode.InnerText } else { '' }
$origWorkDir    = if ($null -ne $preWorkDirNode) { [string]$preWorkDirNode.InnerText } else { '' }
Write-Output "OK  Task $TaskName pre-flight: State=Disabled Enabled=false User=$($prePrincipalCheck.liveUserId) (SID=$($prePrincipalCheck.expectedSid)) LogonType=$($prePrincipalCheck.logonType) RunLevel=$($prePrincipalCheck.runLevel)"
Write-Output "    Current Command : $origCommand"
Write-Output "    Current Args    : $origArgs"
Write-Output "    Current WorkDir : $origWorkDir"

if ($origWorkDir -and (-not (Test-Path -LiteralPath $origWorkDir -PathType Container))) {
    Write-Output "WARN Current WorkingDirectory does not exist on disk: $origWorkDir (will keep if present or use $CodeRoot only if missing)"
}

if ($DryRun.IsPresent) {
    Write-Output "=== DRY RUN COMPLETE -- Zero files or scheduled tasks were modified ==="
    exit 0
}

Write-Output "=== Phase 2: Atomic Backup + Explicit Prior-State Manifest ==="
$ts = (Get-Date).ToString('yyyyMMdd-HHmmss')
$BackupDir = Join-Path $CodeRoot "backup-launcher-pr68-$ts"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$hadExistingLauncher = Test-Path -LiteralPath $LauncherPath -PathType Leaf
$backupLauncherPath  = Join-Path $BackupDir 'disabled.cjs.bak'
$backupTaskXmlPath   = Join-Path $BackupDir 'RBLVNT-Disabled-Runner.xml'
$backupManifestPath  = Join-Path $BackupDir 'backup-manifest.json'
$oldLauncherHash     = $null

if ($hadExistingLauncher) {
    Copy-Item -LiteralPath $LauncherPath -Destination $backupLauncherPath -Force
    $oldLauncherHash = (Get-FileHash -LiteralPath $backupLauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output "OK  Backed up existing disabled.cjs -> $backupLauncherPath (SHA256=$oldLauncherHash)"
} else {
    Write-Output "OK  Recorded prior state: disabled.cjs did NOT previously exist at $LauncherPath"
}

[System.IO.File]::WriteAllText($backupTaskXmlPath, $taskXmlBefore, $utf8NoBom)
$taskXmlBackupSha256 = (Get-FileHash -LiteralPath $backupTaskXmlPath -Algorithm SHA256).Hash.ToLowerInvariant()

$backupManifest = [ordered]@{
    schemaVersion         = 1
    createdAtUtc          = (Get-Date).ToUniversalTime().ToString('o')
    taskName              = $TaskName
    launcherPath          = $LauncherPath
    launcherExistedBefore = [bool]$hadExistingLauncher
    launcherBackupFile    = if ($hadExistingLauncher) { 'disabled.cjs.bak' } else { $null }
    launcherBackupSha256  = $oldLauncherHash
    taskXmlBackupFile     = 'RBLVNT-Disabled-Runner.xml'
    taskXmlBackupSha256   = $taskXmlBackupSha256
    approvedCommitSha     = $ExpectedCommit
    approvedLauncherSha256 = $ApprovedLauncherSha256
}
[System.IO.File]::WriteAllText($backupManifestPath, ($backupManifest | ConvertTo-Json -Depth 4), $utf8NoBom)
Write-Output "OK  Backed up task XML ($taskXmlBackupSha256) and wrote $backupManifestPath"

Write-Output "=== Phase 3: Coordinated Update + Validation (Auto-Rollback on Error) ==="
$stagedPath = "$LauncherPath.staging.$ts"
$prevTmpPath = "$LauncherPath.prev.$ts"
try {
    # 1. Stage & install new disabled.cjs atomically
    $launcherBytes = [System.IO.File]::ReadAllBytes($SourceLauncherPath)
    [System.IO.File]::WriteAllBytes($stagedPath, $launcherBytes)
    if ($hadExistingLauncher) {
        [System.IO.File]::Replace($stagedPath, $LauncherPath, $prevTmpPath)
        Remove-Item -LiteralPath $prevTmpPath -Force -ErrorAction SilentlyContinue
    } else {
        [System.IO.File]::Move($stagedPath, $LauncherPath)
    }

    # Lock launcher ACL read-only for rblvnt-runner
    & icacls $LauncherPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${ExpectedUser}:(RX)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $LauncherPath" }

    $installedHash = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($installedHash -ne $ApprovedLauncherSha256) {
        throw "Installed launcher SHA-256 mismatch ($installedHash != $ApprovedLauncherSha256)"
    }
    Write-Output "OK  Installed $LauncherPath (SHA256=$installedHash)"

    # 2. Update ONLY the task Exec Arguments (disabled.js -> disabled.cjs), preserving S4U, LeastPrivilege, UserId, Disabled (StrictMode-safe)
    [xml]$updatedXml = $taskXmlBefore
    $newArgs = "`"$LauncherPath`" `"$StateDbPath`""
    $uExecNode = $updatedXml.Task.SelectSingleNode("*[local-name()='Actions']/*[local-name()='Exec']")
    if ($null -eq $uExecNode) { throw 'Failed to locate <Exec> action node in task XML.' }
    $uCmdNode = $uExecNode.SelectSingleNode("*[local-name()='Command']")
    if ($null -eq $uCmdNode) {
        $uCmdNode = $updatedXml.CreateElement('Command', $uExecNode.NamespaceURI)
        [void]$uExecNode.AppendChild($uCmdNode)
    }
    $uCmdNode.InnerText = $NodeExe
    $uArgsNode = $uExecNode.SelectSingleNode("*[local-name()='Arguments']")
    if ($null -eq $uArgsNode) {
        $uArgsNode = $updatedXml.CreateElement('Arguments', $uExecNode.NamespaceURI)
        [void]$uExecNode.AppendChild($uArgsNode)
    }
    $uArgsNode.InnerText = $newArgs
    $uSettingsNode = $updatedXml.Task.SelectSingleNode("*[local-name()='Settings']")
    if ($null -eq $uSettingsNode) { throw 'Failed to locate <Settings> node in task XML.' }
    $uEnabledNode = $uSettingsNode.SelectSingleNode("*[local-name()='Enabled']")
    if ($null -eq $uEnabledNode) {
        $uEnabledNode = $updatedXml.CreateElement('Enabled', $uSettingsNode.NamespaceURI)
        [void]$uSettingsNode.AppendChild($uEnabledNode)
    }
    $uEnabledNode.InnerText = 'false'
    $uWorkDirNode = $uExecNode.SelectSingleNode("*[local-name()='WorkingDirectory']")
    if ($null -ne $uWorkDirNode -and $origWorkDir -and (-not (Test-Path -LiteralPath $origWorkDir -PathType Container))) {
        $uWorkDirNode.InnerText = $CodeRoot
    }

    $updatedXmlText = $updatedXml.OuterXml
    if ($updatedXmlText -match 'RELEASE_LAB_AUDIT_TOKEN\s*=|RELEASE_CLOUDFLARE_|PRIVATE_KEY|Bearer\s') {
        throw 'Security guard triggered: secret-like string detected in scheduled task XML'
    }

    Register-ScheduledTask -TaskName $TaskName -Xml $updatedXmlText -Force | Out-Null
    Disable-ScheduledTask -TaskName $TaskName | Out-Null

    # 3. Post-Update Verification (exact action count, executable, arguments, SID principal, S4U/Limited, disabled state)
    $postTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    $postUserId = if ($null -ne $postTask.Principal -and $null -ne $postTask.Principal.PSObject.Properties['UserId'] -and $null -ne $postTask.Principal.UserId) {
        [string]$postTask.Principal.UserId
    } else { '' }
    $postLogonType = if ($null -ne $postTask.Principal -and $null -ne $postTask.Principal.PSObject.Properties['LogonType'] -and $null -ne $postTask.Principal.LogonType) {
        [string]$postTask.Principal.LogonType
    } else { '' }
    $postRunLevel = if ($null -ne $postTask.Principal -and $null -ne $postTask.Principal.PSObject.Properties['RunLevel'] -and $null -ne $postTask.Principal.RunLevel) {
        [string]$postTask.Principal.RunLevel
    } else { '' }
    $verifyXml = Export-ScheduledTask -TaskName $TaskName
    $taskCheck = Assert-ExactDisabledRunnerTaskXml `
        -TaskXml $verifyXml `
        -TaskState $postTask.State.ToString() `
        -TaskUserId $postUserId `
        -TaskLogonType $postLogonType `
        -TaskRunLevel $postRunLevel `
        -ExpectedNodeExe $NodeExe `
        -ExpectedLauncherPath $LauncherPath `
        -ExpectedStateDbPath $StateDbPath `
        -ExpectedUser $ExpectedUser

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
    Write-Output "    Task State   : Disabled (S4U / LeastPrivilege / $($taskCheck.userId) / Actions=$($taskCheck.actionCount))"
    Write-Output "    Task Exec    : $($taskCheck.command)"
    Write-Output "    Task Args    : $($taskCheck.arguments)"
    Write-Output "    Check-Config : $($checkJson.Trim())"
    Write-Output "    Backup Dir   : $BackupDir"
    Write-Output "=== RECONCILIATION COMPLETE -- Runner remains DISABLED (#420 HOLD intact) ==="
} catch {
    $primaryErr = $_.Exception.Message
    Write-Warning "Update or validation FAILED: $primaryErr"
    Write-Warning "Executing COMPLETE AUTOMATIC ROLLBACK from $BackupDir (launcherExistedBefore=$hadExistingLauncher) ..."
    $rollbackErrors = New-Object System.Collections.Generic.List[string]
    try {
        foreach ($tmp in @($stagedPath, $prevTmpPath)) {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        }
        $rbLauncher = Restore-LauncherFromBackupState `
            -LauncherPath $LauncherPath `
            -ExistedBefore ([bool]$hadExistingLauncher) `
            -BackupLauncherPath $backupLauncherPath `
            -ExpectedBackupSha256 $oldLauncherHash `
            -RunnerAccount $ExpectedUser
        Write-Warning "Rollback launcher action: $($rbLauncher.action)"
    } catch {
        $rollbackErrors.Add("Launcher rollback failed: $($_.Exception.Message)")
    }
    try {
        $origXmlRestore = [System.IO.File]::ReadAllText($backupTaskXmlPath, $utf8NoBom)
        Register-ScheduledTask -TaskName $TaskName -Xml $origXmlRestore -Force | Out-Null
        Disable-ScheduledTask -TaskName $TaskName | Out-Null
        $rbTaskState = (Get-ScheduledTask -TaskName $TaskName).State
        if ($rbTaskState -ne 'Disabled') {
            $rollbackErrors.Add("Task $TaskName state after rollback is '$rbTaskState' (expected Disabled)")
        }
    } catch {
        $rollbackErrors.Add("Task XML rollback failed: $($_.Exception.Message)")
    }
    if ($rollbackErrors.Count -gt 0) {
        throw "Update failed ($primaryErr) AND automatic rollback reported errors: $($rollbackErrors -join '; '). Backup preserved at $BackupDir"
    }
    Write-Warning 'COMPLETE AUTOMATIC ROLLBACK SUCCEEDED. Exact prior state restored; task remains disabled.'
    throw
}
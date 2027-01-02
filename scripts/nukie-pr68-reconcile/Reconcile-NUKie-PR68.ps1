<#
.SYNOPSIS
Coordinated NUKie PR #68 launcher-only reconciliation script with scheduled-task compliance verification (MR02 / #311).

.DESCRIPTION
Validates scheduled task RBLVNT-Disabled-Runner against the approved configuration and performs
disabled-mode reconciliation of C:\opt\rblvnt-release-runner\disabled.cjs (and optionally the
allowlisted updated runner scripts release-dispatcher.mjs and release-adapters.mjs via
-SourceScriptsDir) against merged PR #73 (b0888649b222d474969bf567a8311ea16284f3de):
- Requires a valid, independently approved 64-hex -ExpectedLauncherSha256 before installation.
- Verifies pinned Node 24 Authenticode signature and version (v24.x).
- Independently verifies all 7 staged .mjs script SHA-256 pins + 6-file manifest hash.
- Enforces strict protected ACL verification on RELEASE_LAB_AUDIT_TOKEN_FILE:
  protected inheritance, approved principals only, no Deny rules, complete Read permissions
  for rblvnt-runner, and zero mutation/admin permissions.
- Validates existing scheduled task RBLVNT-Disabled-Runner against the approved configuration
  (Disabled, SID-verified rblvnt-runner, S4U, LeastPrivilege/Limited, single Exec with approved
  Node 24 path, disabled.cjs + state.sqlite arguments, and approved or omitted WorkingDirectory).
- If compliant: skips all scheduled-task registration, modification, and disabling operations.
- If noncompliant: stops fail-closed and reports the exact discrepancy without attempting any
  scheduled-task or launcher mutation.
- Tracks actual launcher mutation state explicitly (not_attempted -> attempted -> completed /
  indeterminate) with launcherModified=true recorded ONLY immediately after confirmed replacement,
  preserving crash recovery if execution stops between replacement and manifest persistence.
- Atomically installs disabled.cjs (with read-only RX ACL) and validates post-install integrity,
  read-only task compliance, and --check-config.
- On any failure, verifies actual on-disk launcher state against original and approved hashes,
  restores ONLY when necessary, stops and reports unexpected/unverifiable states without
  overwriting them, and NEVER attempts scheduled-task registration or mutation.
- Supports -DryRun for strictly read-only inspection before applying.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExpectedLauncherSha256,
    [string]$SourceLauncherPath = '',
    [string]$SourceScriptsDir = '',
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

$ExpectedCommit   = 'b0888649b222d474969bf567a8311ea16284f3de'
$ExpectedManifest = 'f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce'
$ExpectedPins = [ordered]@{
    'release-dispatcher.mjs'      = '67fdad5f2548a8f80c691b0c6affffba464beffaaeb9a9bfe2dc58c432289fb7'
    'release-identities.mjs'      = '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'
    'release-credentials.mjs'     = 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'
    'release-adapters.mjs'        = '9cd23d75fa999f263caad40620aa259336751302c10011cb47d8a86f07877319'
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
        [string]$ExpectedWorkingDirectory = 'C:\opt\rblvnt-release-runner',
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
        throw "Task arguments validation failed: Arguments='$args' (expected exact '$expectedQuotedArgs' or '$expectedUnquotedArgs')."
    }

    $wdNodes = @($execNode.SelectNodes("*[local-name()='WorkingDirectory']"))
    if ($wdNodes.Count -gt 1) {
        throw "Task WorkingDirectory validation failed: expected at most 1 <WorkingDirectory>, found $($wdNodes.Count)."
    }
    $workDir = ''
    if ($wdNodes.Count -eq 1) {
        $workDir = ([string]$wdNodes[0].InnerText).Trim()
        if (-not [string]::IsNullOrWhiteSpace($workDir) -and -not [string]::IsNullOrWhiteSpace($ExpectedWorkingDirectory)) {
            $normActualWd   = $workDir.Trim('"').TrimEnd('\')
            $normExpectedWd = $ExpectedWorkingDirectory.Trim('"').TrimEnd('\')
            if ($normActualWd -ine $normExpectedWd) {
                throw "Task WorkingDirectory validation failed: WorkingDirectory='$workDir' (expected '$ExpectedWorkingDirectory' or omitted)."
            }
        }
    }

    return [pscustomobject]@{
        ok               = $true
        enabled          = $false
        userId           = $principalCheck.liveUserId
        principalSid     = $principalCheck.expectedSid
        logonType        = $principalCheck.logonType
        runLevel         = $principalCheck.runLevel
        xmlRunLevel      = $principalCheck.xmlRunLevel
        liveRunLevel     = $principalCheck.liveRunLevel
        actionCount      = 1
        command          = $cmd
        arguments        = $args
        workingDirectory = $workDir
    }
}

function Resolve-LauncherRollbackDecision {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LauncherPath,
        [Parameter(Mandatory = $true)]
        [bool]$ExistedBefore,
        [AllowNull()]
        [string]$OriginalSha256 = $null,
        [Parameter(Mandatory = $true)]
        [string]$ApprovedSha256,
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
    $normAppr = $ApprovedSha256.Trim().ToLowerInvariant()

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
                    detail         = "Unexpected launcher state: '$LauncherPath' is a directory, not a file. Refusing to overwrite or remove."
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
                detail         = "Unexpected launcher state: prior launcher existed (SHA256=$normOrig) but '$LauncherPath' is now missing after $MutationState mutation. Refusing blind overwrite; manual intervention required."
            }
        }
        if ($normOrig -and ($actualSha -ceq $normOrig)) {
            return [pscustomobject]@{
                decision       = 'skip_original_intact'
                requiresAction = $false
                actualState    = 'original_intact'
                actualSha256   = $actualSha
                detail         = "Actual launcher SHA-256 ($actualSha) matches original pre-reconciliation hash; original launcher is intact. Skipping unnecessary restoration."
            }
        }
        if ($actualSha -ceq $normAppr) {
            return [pscustomobject]@{
                decision       = 'restore_from_backup'
                requiresAction = $true
                actualState    = 'approved_installed'
                actualSha256   = $actualSha
                detail         = "Actual launcher SHA-256 ($actualSha) matches approved PR #68 hash (mutationState=$MutationState); restoring original launcher from backup."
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
        if ($actualSha -ceq $normAppr) {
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

function Invoke-LauncherOnlyReconciliation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExpectedLauncherSha256,
        [Parameter(Mandatory = $true)]
        [string]$SourceLauncherPath,
        [string]$SourceScriptsDir = '',
        [switch]$DryRun,
        [string]$CodeRoot = 'C:\opt\rblvnt-release-runner',
        [string]$LauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs',
        [string]$NodeExe = 'C:\Program Files\RBLVNT-Node24\node.exe',
        [string]$StateDbPath = 'C:\ProgramData\rblvnt-release-runner\state.sqlite',
        [string]$AuditTokenPath = 'C:\ProgramData\rblvnt-release-runner\secrets\lab-audit-token.txt',
        [string]$TaskName = 'RBLVNT-Disabled-Runner',
        [string]$ExpectedUser = 'rblvnt-runner',
        [string]$ExpectedCommit = 'b0888649b222d474969bf567a8311ea16284f3de',
        [string]$ExpectedManifest = 'f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce',
        [System.Collections.IDictionary]$ExpectedPins = $null,
        [string]$ExpectedTaskNodeExe = 'C:\Program Files\RBLVNT-Node24\node.exe',
        [string]$ExpectedTaskLauncherPath = 'C:\opt\rblvnt-release-runner\disabled.cjs',
        [string]$ExpectedTaskStateDbPath = 'C:\ProgramData\rblvnt-release-runner\state.sqlite',
        [string]$ExpectedTaskWorkingDirectory = 'C:\opt\rblvnt-release-runner',
        [switch]$EmitOutput,
        [hashtable]$HostOverrides = @{}
    )

    $logLines = New-Object System.Collections.Generic.List[string]
    function Write-ReconcileLog([string]$msg) {
        $logLines.Add($msg)
        if ($EmitOutput.IsPresent) { Write-Output $msg }
    }

    if ($null -eq $ExpectedPins) {
        $ExpectedPins = [ordered]@{
            'release-dispatcher.mjs'      = '67fdad5f2548a8f80c691b0c6affffba464beffaaeb9a9bfe2dc58c432289fb7'
            'release-identities.mjs'      = '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'
            'release-credentials.mjs'     = 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'
            'release-adapters.mjs'        = '9cd23d75fa999f263caad40620aa259336751302c10011cb47d8a86f07877319'
            'release-runner.mjs'          = 'f9e7b610619864425f2c8a7e84678f70024dff465cb604fb0378e769a9f057c8'
            'release-bootstrap-specs.mjs' = 'd5c19030c5c41bebf0e309715b3a13db5c2c50329c40955bbec1d99ed3905433'
            'release-runner-cli.mjs'      = 'a20a829a52eea9370678c6b495198724316819d24356880acd303523f7153f04'
        }
    }

    $UpdatedScriptNames = @('release-dispatcher.mjs', 'release-adapters.mjs')
    $stagingScripts = -not [string]::IsNullOrWhiteSpace($SourceScriptsDir)
    $ScriptsDir = Join-Path $CodeRoot 'scripts'
    $resolveSidOverride = if ($HostOverrides.ContainsKey('ResolveSid')) { $HostOverrides['ResolveSid'] } else { $null }
    $skipAclLock = ($HostOverrides.ContainsKey('SkipAclLock') -and [bool]$HostOverrides['SkipAclLock'])

    # Validate mandatory approved launcher hash immediately (before any host checks)
    $ApprovedLauncherSha256 = Assert-ValidSha256 -Value $ExpectedLauncherSha256 -Name 'ExpectedLauncherSha256'
    if (-not ($HostOverrides.ContainsKey('SkipAdminCheck') -and [bool]$HostOverrides['SkipAdminCheck'])) {
        Assert-Admin
    }

    Write-ReconcileLog "=== Phase 1: Read-Only Pre-Flight Verification (PR #73 @ $ExpectedCommit) ==="

    if (-not ($HostOverrides.ContainsKey('SkipRuntimeAndPinChecks') -and [bool]$HostOverrides['SkipRuntimeAndPinChecks'])) {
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
        Write-ReconcileLog "OK  Node runtime: $NodeExe $nodeVer (Signature=$($sig.Status), Subject=$($sig.SignerCertificate.Subject))"

        # 2. Verify staged .mjs script SHA-256 pins (+ Manifest6 when not staging updated scripts)
        if ($stagingScripts) {
            foreach ($name in $ExpectedPins.Keys) {
                if ($UpdatedScriptNames -contains $name) { continue }
                $fp = Join-Path $ScriptsDir $name
                if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
                    throw "Missing unchanged installed script: $fp"
                }
                $actual = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actual -ne $ExpectedPins[$name]) {
                    throw "Hash mismatch on unchanged script $name (expected $($ExpectedPins[$name]), got $actual)"
                }
            }
            Write-ReconcileLog 'OK  All 5 unchanged installed .mjs script SHA-256 pins verified'
        } else {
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
            Write-ReconcileLog "OK  All 7 .mjs script SHA-256 pins + Manifest6 ($ExpectedManifest) verified"
        }
    }

    if ($stagingScripts) {
        if (-not (Test-Path -LiteralPath $SourceScriptsDir -PathType Container)) {
            throw "Source scripts directory missing: $SourceScriptsDir"
        }
        $srcDirItem = Get-Item -LiteralPath $SourceScriptsDir -Force
        if (($srcDirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing source scripts directory '$SourceScriptsDir': reparse points/symlinks are prohibited."
        }
        if (-not (Test-Path -LiteralPath $ScriptsDir -PathType Container)) {
            throw "Target scripts directory missing: $ScriptsDir"
        }
        foreach ($sName in $UpdatedScriptNames) {
            $sSrc = Join-Path $SourceScriptsDir $sName
            if (-not (Test-Path -LiteralPath $sSrc -PathType Leaf)) {
                throw "Missing source updated script: $sSrc"
            }
            $sSrcItem = Get-Item -LiteralPath $sSrc -Force
            if (($sSrcItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing source script '$sSrc': reparse points/symlinks are prohibited."
            }
            $sSrcHash = (Get-FileHash -LiteralPath $sSrc -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($sSrcHash -ne $ExpectedPins[$sName]) {
                throw "Source script SHA-256 mismatch on $sName (expected $($ExpectedPins[$sName]), got $sSrcHash)"
            }
            $sDst = Join-Path $ScriptsDir $sName
            if (-not (Test-Path -LiteralPath $sDst -PathType Leaf)) {
                throw "Existing target script missing (refusing blind create): $sDst"
            }
            $sDstItem = Get-Item -LiteralPath $sDst -Force
            if (($sDstItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing target script '$sDst': reparse points/symlinks are prohibited."
            }
        }
        Write-ReconcileLog "OK  Verified allowlisted source scripts in ${SourceScriptsDir}: $($UpdatedScriptNames -join ', ')"
    }

    # 3. Verify staged source disabled.cjs against MANDATORY approved SHA-256
    if (-not (Test-Path -LiteralPath $SourceLauncherPath -PathType Leaf)) {
        throw "Source launcher missing: $SourceLauncherPath"
    }
    $sourceLauncherHash = (Get-FileHash -LiteralPath $SourceLauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sourceLauncherHash -ne $ApprovedLauncherSha256) {
        throw "Source launcher SHA-256 mismatch (expected $ApprovedLauncherSha256, got $sourceLauncherHash)"
    }
    Write-ReconcileLog "OK  Source launcher integrity verified: $SourceLauncherPath (SHA256=$sourceLauncherHash)"

    # 4. Verify protected audit token ACLs (protected inheritance, approved principals, no Deny, Read-only for rblvnt-runner)
    if (-not ($HostOverrides.ContainsKey('SkipAuditTokenAcl') -and [bool]$HostOverrides['SkipAuditTokenAcl'])) {
        $aclResult = Assert-ProtectedAuditTokenAcl -Path $AuditTokenPath -RunnerAccount $ExpectedUser
        Write-ReconcileLog "OK  Audit token ACL verified: protected=$($aclResult.protected), $ExpectedUser Read-only (zero Deny/Write/Modify); size=$($aclResult.sizeBytes) bytes (contents never read)"
    }

    # 5. Validate existing scheduled task against APPROVED configuration BEFORE any mutation.
    #    - If compliant: skip all scheduled-task registration, modification, and disabling operations.
    #    - If noncompliant: stop fail-closed and report discrepancy without attempting task mutation.
    $task = if ($HostOverrides.ContainsKey('GetScheduledTask')) {
        & $HostOverrides['GetScheduledTask'] $TaskName
    } else {
        Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    }
    if ($null -eq $task) {
        throw "Scheduled task '$TaskName' not found (zero task or launcher mutations attempted)."
    }
    $taskXmlBefore = if ($HostOverrides.ContainsKey('ExportScheduledTask')) {
        [string](& $HostOverrides['ExportScheduledTask'] $TaskName)
    } else {
        [string](Export-ScheduledTask -TaskName $TaskName)
    }

    $liveState = [string]$task.State
    if ($liveState -eq 'Running') {
        throw "Refusing update: scheduled task '$TaskName' is currently Running (zero task or launcher mutations attempted)."
    }
    $liveUserId = if ($null -ne $task.Principal -and $null -ne $task.Principal.PSObject.Properties['UserId'] -and $null -ne $task.Principal.UserId) {
        [string]$task.Principal.UserId
    } else { '' }
    $liveLogonType = if ($null -ne $task.Principal -and $null -ne $task.Principal.PSObject.Properties['LogonType'] -and $null -ne $task.Principal.LogonType) {
        [string]$task.Principal.LogonType
    } else { '' }
    $liveRunLevel = if ($null -ne $task.Principal -and $null -ne $task.Principal.PSObject.Properties['RunLevel'] -and $null -ne $task.Principal.RunLevel) {
        [string]$task.Principal.RunLevel
    } else { '' }

    $preTaskCheck = $null
    try {
        $preTaskCheck = Assert-ExactDisabledRunnerTaskXml `
            -TaskXml $taskXmlBefore `
            -TaskState $liveState `
            -TaskUserId $liveUserId `
            -TaskLogonType $liveLogonType `
            -TaskRunLevel $liveRunLevel `
            -ExpectedNodeExe $ExpectedTaskNodeExe `
            -ExpectedLauncherPath $ExpectedTaskLauncherPath `
            -ExpectedStateDbPath $ExpectedTaskStateDbPath `
            -ExpectedUser $ExpectedUser `
            -ExpectedWorkingDirectory $ExpectedTaskWorkingDirectory `
            -ResolveSid $resolveSidOverride
    } catch {
        $discrepancy = $_.Exception.Message
        Write-Warning "TASK NONCOMPLIANT: Existing scheduled task '$TaskName' does not match approved configuration."
        Write-Warning "Discrepancy : $discrepancy"
        Write-Warning 'Action      : Stopping fail-closed. Zero scheduled-task or launcher mutations were attempted.'
        throw "Scheduled task '$TaskName' is noncompliant with approved configuration (zero task or launcher mutations attempted): $discrepancy"
    }

    Write-ReconcileLog "OK  Task $TaskName ALREADY COMPLIANT: State=Disabled Enabled=false User=$($preTaskCheck.userId) (SID=$($preTaskCheck.principalSid)) LogonType=$($preTaskCheck.logonType) RunLevel=$($preTaskCheck.runLevel)"
    Write-ReconcileLog "    Command : $($preTaskCheck.command)"
    Write-ReconcileLog "    Args    : $($preTaskCheck.arguments)"
    Write-ReconcileLog "    WorkDir : $(if ([string]::IsNullOrWhiteSpace($preTaskCheck.workingDirectory)) { '<omitted>' } else { $preTaskCheck.workingDirectory })"
    Write-ReconcileLog 'OK  Skipping all scheduled-task registration, modification, and disabling operations (launcher-only reconciliation).'

    if ($DryRun.IsPresent) {
        Write-ReconcileLog '=== DRY RUN COMPLETE -- Task compliant; zero files or scheduled tasks were modified ==='
        if (-not $EmitOutput.IsPresent) {
            return [pscustomobject]@{
                ok                    = $true
                dryRun                = $true
                taskCompliant         = $true
                launcherMutationState = 'not_attempted'
                launcherModified      = $false
                scriptsModified       = $false
                taskModified          = $false
                backupDir             = $null
                installedSha256       = $null
                logs                  = $logLines.ToArray()
            }
        }
        return
    }

    Write-ReconcileLog '=== Phase 2: Atomic Backup + Explicit Mutation-Tracking Manifest ==='
    $ts = (Get-Date).ToString('yyyyMMdd-HHmmss-fff')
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
        Write-ReconcileLog "OK  Backed up existing disabled.cjs -> $backupLauncherPath (SHA256=$oldLauncherHash)"
    } else {
        Write-ReconcileLog "OK  Recorded prior state: disabled.cjs did NOT previously exist at $LauncherPath"
    }

    $stagedScriptRecords = New-Object System.Collections.ArrayList
    if ($stagingScripts) {
        foreach ($sName in $UpdatedScriptNames) {
            $sTarget = Join-Path $ScriptsDir $sName
            $sBakFile = "$sName.bak"
            $sBakPath = Join-Path $BackupDir $sBakFile
            Copy-Item -LiteralPath $sTarget -Destination $sBakPath -Force
            $sOrigHash = (Get-FileHash -LiteralPath $sBakPath -Algorithm SHA256).Hash.ToLowerInvariant()
            [void]$stagedScriptRecords.Add([ordered]@{
                name           = $sName
                targetPath     = $sTarget
                backupFile     = $sBakFile
                backupSha256   = $sOrigHash
                approvedSha256 = $ExpectedPins[$sName]
                mutationState  = 'not_attempted'
                modified       = $false
            })
            Write-ReconcileLog "OK  Backed up existing $sName -> $sBakPath (SHA256=$sOrigHash)"
        }
    }

    [System.IO.File]::WriteAllText($backupTaskXmlPath, $taskXmlBefore, $utf8NoBom)
    $taskXmlBackupSha256 = (Get-FileHash -LiteralPath $backupTaskXmlPath -Algorithm SHA256).Hash.ToLowerInvariant()

    # Track actual component mutations explicitly; rollback restores ONLY when verified necessary.
    # launcherMutationState transitions: not_attempted -> attempted (persisted pre-replace for crash recovery)
    # -> completed (launcherModified=true persisted immediately post-replace) | indeterminate (ambiguous failure).
    $mutations = [ordered]@{
        launcherMutationState = 'not_attempted'
        launcherModified      = $false
        scriptsModified       = $false
        taskModified          = $false
    }

    $backupManifest = [ordered]@{
        schemaVersion          = 2
        reconciliationScope    = if ($stagingScripts) { 'launcher-and-scripts' } else { 'launcher-only' }
        createdAtUtc           = (Get-Date).ToUniversalTime().ToString('o')
        taskName               = $TaskName
        launcherPath           = $LauncherPath
        launcherExistedBefore  = [bool]$hadExistingLauncher
        launcherBackupFile     = if ($hadExistingLauncher) { 'disabled.cjs.bak' } else { $null }
        launcherBackupSha256   = $oldLauncherHash
        taskXmlBackupFile      = 'RBLVNT-Disabled-Runner.xml'
        taskXmlBackupSha256    = $taskXmlBackupSha256
        launcherMutationState  = 'not_attempted'
        launcherModified       = $false
        taskModified           = $false
        approvedCommitSha      = $ExpectedCommit
        approvedManifestSha256 = $ExpectedManifest
        approvedLauncherSha256 = $ApprovedLauncherSha256
    }
    if ($stagingScripts) {
        $backupManifest['stagedScripts'] = @($stagedScriptRecords)
    }

    function Save-BackupManifest([string]$stageLabel) {
        if ($stagingScripts) {
            $backupManifest['stagedScripts'] = @($stagedScriptRecords)
        }
        if ($HostOverrides.ContainsKey('WriteManifest')) {
            & $HostOverrides['WriteManifest'] $backupManifestPath $backupManifest $stageLabel
        } else {
            [System.IO.File]::WriteAllText($backupManifestPath, ($backupManifest | ConvertTo-Json -Depth 6), $utf8NoBom)
        }
    }

    Save-BackupManifest 'not_attempted'
    Write-ReconcileLog "OK  Recorded read-only task XML snapshot ($taskXmlBackupSha256) and wrote $backupManifestPath (scope=$($backupManifest.reconciliationScope), launcherMutationState=not_attempted, launcherModified=False, taskModified=False)"

    Write-ReconcileLog '=== Phase 3: Atomic Installation + Validation (Mutation-Tracked Auto-Rollback) ==='
    $stagedPath = "$LauncherPath.staging.$ts"
    $prevTmpPath = "$LauncherPath.prev.$ts"
    $scriptTmpFiles = New-Object System.Collections.Generic.List[string]
    try {
        # 0. Optionally stage allowlisted updated .mjs scripts atomically with per-file mutation tracking
        if ($stagingScripts) {
            foreach ($rec in $stagedScriptRecords) {
                $sSrcPath = Join-Path $SourceScriptsDir $rec.name
                $sDstPath = $rec.targetPath
                $sStagedPath = "$sDstPath.staging.$ts"
                $sPrevTmpPath = "$sDstPath.prev.$ts"
                $scriptTmpFiles.Add($sStagedPath)
                $scriptTmpFiles.Add($sPrevTmpPath)

                $sBytes = [System.IO.File]::ReadAllBytes($sSrcPath)
                if ($HostOverrides.ContainsKey('WriteScriptStagingFile')) {
                    & $HostOverrides['WriteScriptStagingFile'] $sStagedPath $sBytes $rec.name
                } else {
                    [System.IO.File]::WriteAllBytes($sStagedPath, $sBytes)
                }

                $rec.mutationState = 'attempted'
                $rec.modified = $false
                Save-BackupManifest "script_attempted:$($rec.name)"

                try {
                    if ($HostOverrides.ContainsKey('ReplaceStagedScript')) {
                        & $HostOverrides['ReplaceStagedScript'] $sStagedPath $sDstPath $sPrevTmpPath $rec.name
                    } else {
                        [System.IO.File]::Replace($sStagedPath, $sDstPath, $sPrevTmpPath)
                        Remove-Item -LiteralPath $sPrevTmpPath -Force -ErrorAction SilentlyContinue
                    }
                } catch {
                    $rec.mutationState = 'indeterminate'
                    $rec.modified = $false
                    try { Save-BackupManifest "script_indeterminate:$($rec.name)" } catch { Write-Warning "Unable to persist indeterminate script manifest state for $($rec.name): $($_.Exception.Message)" }
                    throw
                }

                $rec.mutationState = 'completed'
                $rec.modified = $true
                $mutations.scriptsModified = $true
                Save-BackupManifest "script_completed:$($rec.name)"

                if (-not $skipAclLock) {
                    & icacls $sDstPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${ExpectedUser}:(RX)" | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $sDstPath" }
                }

                $sInstalledHash = (Get-FileHash -LiteralPath $sDstPath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($sInstalledHash -ne $rec.approvedSha256) {
                    throw "Installed script SHA-256 mismatch on $($rec.name) ($sInstalledHash != $($rec.approvedSha256))"
                }
                Write-ReconcileLog "OK  Installed $sDstPath (SHA256=$sInstalledHash; mutationState=completed, modified=True)"
            }

            if (-not ($HostOverrides.ContainsKey('SkipRuntimeAndPinChecks') -and [bool]$HostOverrides['SkipRuntimeAndPinChecks'])) {
                foreach ($name in $ExpectedPins.Keys) {
                    $fp = Join-Path $ScriptsDir $name
                    $actual = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actual -ne $ExpectedPins[$name]) {
                        throw "Post-stage script SHA-256 mismatch on $name (expected $($ExpectedPins[$name]), got $actual)"
                    }
                }
                $env:RELEASE_TRUSTED_CODE_ROOT = $CodeRoot
                $postManifestOut = (& $NodeExe (Join-Path $ScriptsDir 'release-runner-cli.mjs') --print-manifest) | ConvertFrom-Json
                Remove-Item Env:RELEASE_TRUSTED_CODE_ROOT -ErrorAction SilentlyContinue
                if ($postManifestOut.manifestSha256 -ne $ExpectedManifest) {
                    throw "Post-stage Manifest6 mismatch (expected $ExpectedManifest, got $($postManifestOut.manifestSha256))"
                }
                Write-ReconcileLog "OK  Post-stage verification: all 7 .mjs pins + Manifest6 ($ExpectedManifest) verified"
            }
        }
        # 1. Stage new disabled.cjs bytes (launcher target NOT yet attempted or modified)
        $launcherBytes = [System.IO.File]::ReadAllBytes($SourceLauncherPath)
        if ($HostOverrides.ContainsKey('WriteStagingFile')) {
            & $HostOverrides['WriteStagingFile'] $stagedPath $launcherBytes
        } else {
            [System.IO.File]::WriteAllBytes($stagedPath, $launcherBytes)
        }

        # 2. Persist 'attempted' (launcherModified STILL false) BEFORE atomic replace/move to preserve
        #    crash recovery if execution stops between replacement and post-replace manifest persistence.
        $mutations.launcherMutationState = 'attempted'
        $backupManifest.launcherMutationState = 'attempted'
        $backupManifest.launcherModified = $false
        Save-BackupManifest 'attempted'

        # 3. Perform atomic File.Replace / File.Move; mark 'indeterminate' on any replacement exception
        try {
            if ($HostOverrides.ContainsKey('ReplaceLauncher')) {
                & $HostOverrides['ReplaceLauncher'] $stagedPath $LauncherPath $prevTmpPath ([bool]$hadExistingLauncher)
            } else {
                if ($hadExistingLauncher) {
                    [System.IO.File]::Replace($stagedPath, $LauncherPath, $prevTmpPath)
                    Remove-Item -LiteralPath $prevTmpPath -Force -ErrorAction SilentlyContinue
                } else {
                    [System.IO.File]::Move($stagedPath, $LauncherPath)
                }
            }
        } catch {
            $mutations.launcherMutationState = 'indeterminate'
            $mutations.launcherModified = $false
            $backupManifest.launcherMutationState = 'indeterminate'
            $backupManifest.launcherModified = $false
            try { Save-BackupManifest 'indeterminate' } catch { Write-Warning "Unable to persist indeterminate manifest state: $($_.Exception.Message)" }
            throw
        }

        # 4. Replacement confirmed succeeded: record completed mutation immediately in runtime & manifest
        $mutations.launcherMutationState = 'completed'
        $mutations.launcherModified = $true
        $backupManifest.launcherMutationState = 'completed'
        $backupManifest.launcherModified = $true
        Save-BackupManifest 'completed'

        # Lock launcher ACL read-only for rblvnt-runner
        if (-not $skipAclLock) {
            & icacls $LauncherPath /inheritance:r /grant:r 'Administrators:(F)' 'SYSTEM:(F)' "${ExpectedUser}:(RX)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed on $LauncherPath" }
        }

        $installedHash = (Get-FileHash -LiteralPath $LauncherPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($installedHash -ne $ApprovedLauncherSha256) {
            throw "Installed launcher SHA-256 mismatch ($installedHash != $ApprovedLauncherSha256)"
        }
        Write-ReconcileLog "OK  Installed $LauncherPath (SHA256=$installedHash; launcherMutationState=completed, launcherModified=True)"

        # 2. Scheduled task intentionally untouched (already verified compliant in Phase 1)
        Write-ReconcileLog "OK  Scheduled task $TaskName untouched (taskModified=False; zero task mutations performed)"

        # 3. Post-Installation Read-Only Verification
        $postTask = if ($HostOverrides.ContainsKey('GetScheduledTask')) {
            & $HostOverrides['GetScheduledTask'] $TaskName
        } else {
            Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        }
        $postUserId = if ($null -ne $postTask.Principal -and $null -ne $postTask.Principal.PSObject.Properties['UserId'] -and $null -ne $postTask.Principal.UserId) {
            [string]$postTask.Principal.UserId
        } else { '' }
        $postLogonType = if ($null -ne $postTask.Principal -and $null -ne $postTask.Principal.PSObject.Properties['LogonType'] -and $null -ne $postTask.Principal.LogonType) {
            [string]$postTask.Principal.LogonType
        } else { '' }
        $postRunLevel = if ($null -ne $postTask.Principal -and $null -ne $postTask.Principal.PSObject.Properties['RunLevel'] -and $null -ne $postTask.Principal.RunLevel) {
            [string]$postTask.Principal.RunLevel
        } else { '' }
        $verifyXml = if ($HostOverrides.ContainsKey('ExportScheduledTask')) {
            [string](& $HostOverrides['ExportScheduledTask'] $TaskName)
        } else {
            [string](Export-ScheduledTask -TaskName $TaskName)
        }
        $taskCheck = Assert-ExactDisabledRunnerTaskXml `
            -TaskXml $verifyXml `
            -TaskState $postTask.State.ToString() `
            -TaskUserId $postUserId `
            -TaskLogonType $postLogonType `
            -TaskRunLevel $postRunLevel `
            -ExpectedNodeExe $ExpectedTaskNodeExe `
            -ExpectedLauncherPath $ExpectedTaskLauncherPath `
            -ExpectedStateDbPath $ExpectedTaskStateDbPath `
            -ExpectedUser $ExpectedUser `
            -ExpectedWorkingDirectory $ExpectedTaskWorkingDirectory `
            -ResolveSid $resolveSidOverride

        # Run launcher --check-config (verifies all 7 pins, Manifest6, R_OK on audit token file, and disabled=false)
        $checkJson = ''
        $checkExit = 0
        if ($HostOverrides.ContainsKey('RunCheckConfig')) {
            $checkRes = & $HostOverrides['RunCheckConfig'] $NodeExe $LauncherPath $StateDbPath
            $checkExit = [int]$checkRes.exitCode
            $checkJson = [string]$checkRes.output
        } else {
            $checkJson = (& $NodeExe $LauncherPath $StateDbPath --check-config) | Out-String
            $checkExit = $LASTEXITCODE
        }
        if ($checkExit -ne 0) {
            throw "Launcher --check-config failed (exit $checkExit): $checkJson"
        }
        $checkObj = $checkJson.Trim() | ConvertFrom-Json
        if (-not ($checkObj.ok -eq $true -and $checkObj.enabled -eq $false -and $checkObj.durableState -eq $true -and $checkObj.providersConfigured -eq $false)) {
            throw "Unexpected --check-config output: $checkJson"
        }

        Write-ReconcileLog 'OK  Post-installation validation PASSED:'
        Write-ReconcileLog "    Scope        : $($backupManifest.reconciliationScope) (launcherModified=True, scriptsModified=$($mutations.scriptsModified), taskModified=False)"
        Write-ReconcileLog "    Task State   : Disabled (untouched; S4U / $($taskCheck.runLevel) / $($taskCheck.userId) / Actions=$($taskCheck.actionCount))"
        Write-ReconcileLog "    Task Exec    : $($taskCheck.command)"
        Write-ReconcileLog "    Task Args    : $($taskCheck.arguments)"
        Write-ReconcileLog "    Check-Config : $($checkJson.Trim())"
        Write-ReconcileLog "    Backup Dir   : $BackupDir"
        Write-ReconcileLog '=== RECONCILIATION COMPLETE -- Runner remains DISABLED (#420 HOLD intact) ==='
        if (-not $EmitOutput.IsPresent) {
            return [pscustomobject]@{
                ok                    = $true
                dryRun                = $false
                taskCompliant         = $true
                reconciliationScope   = $backupManifest.reconciliationScope
                launcherMutationState = $mutations.launcherMutationState
                launcherModified      = $true
                scriptsModified       = [bool]$mutations.scriptsModified
                taskModified          = $false
                backupDir             = $BackupDir
                installedSha256       = $installedHash
                logs                  = $logLines.ToArray()
            }
        }
        return
    } catch {
        $primaryErr = $_.Exception.Message
        Write-Warning "Installation or validation FAILED: $primaryErr"
        Write-Warning "Executing MUTATION-TRACKED AUTOMATIC ROLLBACK from $BackupDir (launcherMutationState=$($mutations.launcherMutationState), launcherModified=$($mutations.launcherModified), scriptsModified=$($mutations.scriptsModified), taskModified=$($mutations.taskModified), launcherExistedBefore=$hadExistingLauncher) ..."
        $rollbackErrors = New-Object System.Collections.Generic.List[string]
        $manualInterventionErr = $null
        try {
            foreach ($tmp in (@($stagedPath, $prevTmpPath) + @($scriptTmpFiles))) {
                if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
            }
            $rbDecision = Resolve-LauncherRollbackDecision `
                -LauncherPath $LauncherPath `
                -ExistedBefore ([bool]$hadExistingLauncher) `
                -OriginalSha256 $oldLauncherHash `
                -ApprovedSha256 $ApprovedLauncherSha256 `
                -MutationState $mutations.launcherMutationState
            Write-Warning "Rollback launcher inspection: decision=$($rbDecision.decision) actualState=$($rbDecision.actualState) -- $($rbDecision.detail)"

            if ($rbDecision.decision -eq 'manual_intervention_required') {
                $manualInterventionErr = "MANUAL INTERVENTION REQUIRED: $($rbDecision.detail)"
                $rollbackErrors.Add($manualInterventionErr)
            } elseif ($rbDecision.requiresAction) {
                $rbLauncher = Restore-LauncherFromBackupState `
                    -LauncherPath $LauncherPath `
                    -ExistedBefore ([bool]$hadExistingLauncher) `
                    -BackupLauncherPath $backupLauncherPath `
                    -ExpectedBackupSha256 $oldLauncherHash `
                    -RunnerAccount $ExpectedUser `
                    -SkipAclLock:$skipAclLock
                Write-Warning "Rollback launcher action: $($rbLauncher.action)"
            } else {
                Write-Warning "Rollback skipped launcher write ($($rbDecision.decision))."
            }
        } catch {
            $rollbackErrors.Add("Launcher rollback failed: $($_.Exception.Message)")
        }

        if ($stagingScripts -and $stagedScriptRecords.Count -gt 0) {
            for ($i = $stagedScriptRecords.Count - 1; $i -ge 0; $i--) {
                $rec = $stagedScriptRecords[$i]
                try {
                    $sRbDec = Resolve-LauncherRollbackDecision `
                        -LauncherPath $rec.targetPath `
                        -ExistedBefore $true `
                        -OriginalSha256 $rec.backupSha256 `
                        -ApprovedSha256 $rec.approvedSha256 `
                        -MutationState $rec.mutationState
                    Write-Warning "Rollback script inspection ($($rec.name)): decision=$($sRbDec.decision) actualState=$($sRbDec.actualState) -- $($sRbDec.detail)"
                    if ($sRbDec.decision -eq 'manual_intervention_required') {
                        $rollbackErrors.Add("MANUAL INTERVENTION REQUIRED ($($rec.name)): $($sRbDec.detail)")
                    } elseif ($sRbDec.requiresAction) {
                        $sRbRes = Restore-LauncherFromBackupState `
                            -LauncherPath $rec.targetPath `
                            -ExistedBefore $true `
                            -BackupLauncherPath (Join-Path $BackupDir $rec.backupFile) `
                            -ExpectedBackupSha256 $rec.backupSha256 `
                            -RunnerAccount $ExpectedUser `
                            -SkipAclLock:$skipAclLock
                        Write-Warning "Rollback script action ($($rec.name)): $($sRbRes.action)"
                    } else {
                        Write-Warning "Rollback skipped script write ($($rec.name): $($sRbDec.decision))."
                    }
                } catch {
                    $rollbackErrors.Add("Script rollback failed ($($rec.name)): $($_.Exception.Message)")
                }
            }
        }

        # Task was never modified; rollback MUST NOT attempt task registration or mutation.
        Write-Warning 'Rollback skipped scheduled-task restoration (taskModified=False; task was never mutated).'
        try {
            $rbTask = if ($HostOverrides.ContainsKey('GetScheduledTask')) {
                & $HostOverrides['GetScheduledTask'] $TaskName
            } else {
                Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
            }
            if ($rbTask.State.ToString() -cne 'Disabled') {
                $rollbackErrors.Add("Read-only post-rollback task check: $TaskName state is '$($rbTask.State)' (expected Disabled)")
            }
        } catch {
            $rollbackErrors.Add("Read-only post-rollback task check failed: $($_.Exception.Message)")
        }

        if ($rollbackErrors.Count -gt 0) {
            throw "Update failed ($primaryErr) AND automatic rollback reported errors: $($rollbackErrors -join '; '). Backup preserved at $BackupDir"
        }
        Write-Warning 'COMPLETE AUTOMATIC ROLLBACK SUCCEEDED (zero task mutations). Task remains disabled.'
        throw
    }
}

Invoke-LauncherOnlyReconciliation `
    -ExpectedLauncherSha256 $ExpectedLauncherSha256 `
    -SourceLauncherPath $SourceLauncherPath `
    -SourceScriptsDir $SourceScriptsDir `
    -DryRun:$DryRun `
    -CodeRoot $CodeRoot `
    -LauncherPath $LauncherPath `
    -NodeExe $NodeExe `
    -StateDbPath $StateDbPath `
    -AuditTokenPath $AuditTokenPath `
    -TaskName $TaskName `
    -ExpectedUser $ExpectedUser `
    -ExpectedCommit $ExpectedCommit `
    -ExpectedManifest $ExpectedManifest `
    -ExpectedPins $ExpectedPins `
    -ExpectedTaskNodeExe $NodeExe `
    -ExpectedTaskLauncherPath $LauncherPath `
    -ExpectedTaskStateDbPath $StateDbPath `
    -ExpectedTaskWorkingDirectory $CodeRoot `
    -EmitOutput
exit 0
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
$ExpectedManifest = 'f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce'
$RequiredS4uAuthToken = 'AUTHORIZED-DISABLED-S4U-DRILL'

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

function Test-LoopbackPortClosed {
    param(
        [int]$Port = 8788,
        [int]$ConnectTimeoutMs = 3500,
        [scriptblock]$GetActiveListeners = $null,
        [scriptblock]$ProbeConnect = $null
    )
    if ($Port -lt 1 -or $Port -gt 65535 -or $ConnectTimeoutMs -lt 1) {
        return $false
    }

    # Step 1: Authoritative OS TCP listener query; any exception or null/inconclusive result fails closed.
    try {
        $listeners = if ($null -ne $GetActiveListeners) {
            & $GetActiveListeners
        } else {
            [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        }
    } catch {
        return $false
    }
    if ($null -eq $listeners) {
        return $false
    }
    foreach ($ep in @($listeners)) {
        if ($null -eq $ep) { return $false }
        $epPort = if ($ep.PSObject.Properties['Port']) {
            $ep.Port
        } elseif ($ep.PSObject.Properties['LocalPort']) {
            $ep.LocalPort
        } else {
            return $false
        }
        if ([int]$epPort -eq $Port) {
            return $false
        }
    }

    # Step 2: Active loopback TCP connect probe requiring POSITIVE confirmation of closure
    # (SocketError.ConnectionRefused within $ConnectTimeoutMs). Timeouts, successful connects,
    # other socket errors, and unexpected exceptions all fail closed ($false).
    if ($null -ne $ProbeConnect) {
        try {
            $probe = & $ProbeConnect $Port $ConnectTimeoutMs
            if ($null -eq $probe) { return $false }
            $pTimedOut = ($probe.PSObject.Properties['timedOut'] -and ($probe.timedOut -eq $true))
            $pConnected = ($probe.PSObject.Properties['connected'] -and ($probe.connected -eq $true))
            $pRefused = ($probe.PSObject.Properties['connectionRefused'] -and ($probe.connectionRefused -eq $true))
            if ($pTimedOut -or $pConnected) { return $false }
            return $pRefused
        } catch {
            return $false
        }
    }

    $tcp = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect('127.0.0.1', $Port, $null, $null)
        $signaled = $ar.AsyncWaitHandle.WaitOne($ConnectTimeoutMs, $false)
        if (-not $signaled) {
            return $false
        }
        try {
            $tcp.EndConnect($ar)
            return $false
        } catch {
            $ex = $_.Exception
            while ($null -ne $ex.InnerException) { $ex = $ex.InnerException }
            if (($ex -is [System.Net.Sockets.SocketException]) -and
                ($ex.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused)) {
                return $true
            }
            return $false
        }
    } catch {
        return $false
    } finally {
        if ($null -ne $tcp) {
            try { $tcp.Dispose() } catch { }
        }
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
        $errors.Add('Cleanup verification failed: loopback port 127.0.0.1:8788 could not be positively confirmed closed.')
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

Write-Output '=== 3. Exact Scheduled Task Security & Action Validation ==='
$liveTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
$liveUserId = if ($null -ne $liveTask.Principal -and $null -ne $liveTask.Principal.PSObject.Properties['UserId'] -and $null -ne $liveTask.Principal.UserId) {
    [string]$liveTask.Principal.UserId
} else { '' }
$liveLogonType = if ($null -ne $liveTask.Principal -and $null -ne $liveTask.Principal.PSObject.Properties['LogonType'] -and $null -ne $liveTask.Principal.LogonType) {
    [string]$liveTask.Principal.LogonType
} else { '' }
$liveRunLevel = if ($null -ne $liveTask.Principal -and $null -ne $liveTask.Principal.PSObject.Properties['RunLevel'] -and $null -ne $liveTask.Principal.RunLevel) {
    [string]$liveTask.Principal.RunLevel
} else { '' }
$taskXml = Export-ScheduledTask -TaskName $TaskName
$taskCheck = Assert-ExactDisabledRunnerTaskXml `
    -TaskXml $taskXml `
    -TaskState $liveTask.State.ToString() `
    -TaskUserId $liveUserId `
    -TaskLogonType $liveLogonType `
    -TaskRunLevel $liveRunLevel `
    -ExpectedNodeExe $NodeExe `
    -ExpectedLauncherPath $LauncherPath `
    -ExpectedStateDbPath $StateDbPath `
    -ExpectedUser $ExpectedUser
Write-Output "PASS Task XML: State=Disabled Enabled=false User=$($taskCheck.userId) (SID=$($taskCheck.principalSid)) LogonType=$($taskCheck.logonType) RunLevel=$($taskCheck.runLevel) Actions=$($taskCheck.actionCount)"
Write-Output "     Exec: $($taskCheck.command) $($taskCheck.arguments)"

Write-Output '=== 4. Audit Credential File ACL Proof (Consistent Fail-Closed Verification) ==='
$aclResult = Assert-ProtectedAuditTokenAcl -Path $AuditTokenPath -RunnerAccount $ExpectedUser
Write-Output "PASS Audit token ACL: protected=$($aclResult.protected), approved principals only, zero Deny rules, $ExpectedUser Read-only (size=$($aclResult.sizeBytes) bytes; contents never read)"

Write-Output '=== 5. Port 127.0.0.1:8788 Idle Check (Fail-Closed Positive Closure Confirmation) ==='
if (-not (Test-LoopbackPortClosed -Port 8788)) {
    throw 'Port 127.0.0.1:8788 could not be positively confirmed closed (listener active, timeout, or inconclusive check)!'
}
Write-Output 'PASS Port 127.0.0.1:8788 positively confirmed closed (zero listeners + ConnectionRefused)'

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

# Re-confirm exact scheduled-task action/executable/arguments/security posture immediately before S4U drill
$preDrillTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
$preDrillUserId = if ($null -ne $preDrillTask.Principal -and $null -ne $preDrillTask.Principal.PSObject.Properties['UserId'] -and $null -ne $preDrillTask.Principal.UserId) {
    [string]$preDrillTask.Principal.UserId
} else { '' }
$preDrillLogonType = if ($null -ne $preDrillTask.Principal -and $null -ne $preDrillTask.Principal.PSObject.Properties['LogonType'] -and $null -ne $preDrillTask.Principal.LogonType) {
    [string]$preDrillTask.Principal.LogonType
} else { '' }
$preDrillRunLevel = if ($null -ne $preDrillTask.Principal -and $null -ne $preDrillTask.Principal.PSObject.Properties['RunLevel'] -and $null -ne $preDrillTask.Principal.RunLevel) {
    [string]$preDrillTask.Principal.RunLevel
} else { '' }
$preDrillXml = Export-ScheduledTask -TaskName $TaskName
[void](Assert-ExactDisabledRunnerTaskXml `
    -TaskXml $preDrillXml `
    -TaskState $preDrillTask.State.ToString() `
    -TaskUserId $preDrillUserId `
    -TaskLogonType $preDrillLogonType `
    -TaskRunLevel $preDrillRunLevel `
    -ExpectedNodeExe $NodeExe `
    -ExpectedLauncherPath $LauncherPath `
    -ExpectedStateDbPath $StateDbPath `
    -ExpectedUser $ExpectedUser)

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
        $nonLoopback = @($bind | Where-Object { $_.LocalAddress -ne '127.0.0.1' })
        if ($bind.Count -eq 0 -or $nonLoopback.Count -gt 0) {
            throw "Cycle ${cycle}: non-loopback listener detected!"
        }

        # Confirm mutating endpoints fail closed with HTTP 503 DISPATCHER_DISABLED
        foreach ($ep in @('/v1/authorizations', '/v1/releases')) {
            $statusCode = 0
            $bodyText = ''
            try {
                Invoke-WebRequest -UseBasicParsing -Method Post -Uri "http://127.0.0.1:8788$ep" -ContentType 'application/json' -Body '{}' -TimeoutSec 2 | Out-Null
            } catch {
                if ($null -ne $_.Exception.PSObject.Properties['Response'] -and $null -ne $_.Exception.Response) {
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
            -GetTaskEnabledFlag {
                $cXml = [xml](Export-ScheduledTask -TaskName $TaskName)
                $cEnNode = $cXml.Task.SelectSingleNode("*[local-name()='Settings']/*[local-name()='Enabled']")
                if ($null -ne $cEnNode) { [string]$cEnNode.InnerText } else { '' }
            } `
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
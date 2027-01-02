<#
.SYNOPSIS
Permanent Windows PowerShell 5.1 StrictMode regression test suite for the NUKie PR #68 package (MR02 / #311).

.DESCRIPTION
Covers:
1. Static AST, pure 7-bit ASCII, unchanged disabled.cjs SHA-256, and static proof that
   Reconcile-NUKie-PR68.ps1 contains ZERO scheduled-task mutation command invocations.
2. Complete Diagnose-NUKie-PR68.ps1 execution path under Set-StrictMode -Version Latest:
   - Compliant NUKIE task XML (numeric SID, omitted RunLevel, live Limited, WorkingDirectory,
     unquoted disabled.cjs + state.sqlite arguments).
   - Noncompliant sanitized XML fixture (disabled.js) reported as FAIL without recommending task mutation.
   - Multi-failure single-pass collection (9+ simultaneous security, compatibility, prerequisite,
     and permission failures all collected together in one diagnostic run).
   - Real CLI subprocess execution of Diagnose-NUKie-PR68.ps1 validating human summary + JSON block.
3. Launcher-only reconciliation & atomic mutation-tracked rollback (Reconcile-NUKie-PR68.ps1 & Rollback-NUKie-PR68.ps1):
   - Compliant task: DryRun, successful launcher-only install, automatic launcher rollback,
     and manual rollback all execute with ZERO scheduled-task mutation calls.
   - Failure-injection durability matrix (not_attempted / attempted / completed / indeterminate):
     1) Failure before replacement (0 restore writes, 0 task mutations).
     2) Replacement failure with original launcher intact (0 restore writes, 0 task mutations).
     3) Failed initial installation with no previous launcher (0 restore writes, 0 task mutations).
     4) Successful replacement followed by validation failure (restores original / removes new).
     5) Manifest persistence failure after replacement (live auto-rollback + post-crash manual rollback).
     6) Unexpected launcher state (unknown hash or unexpected missing file) stops and reports
        MANUAL INTERVENTION REQUIRED without overwriting or deleting target.
   - Noncompliant task (disabled.js, wrong WorkingDirectory, elevated RunLevel): stops fail-closed,
     reports discrepancy, and makes ZERO launcher, backup, or scheduled-task mutations.
   - Strict Boolean validation of launcherModified / taskModified and skip-when-unmodified rollback.
4. Fail-fast preservation on Reconcile-NUKie-PR68.ps1, Verify-NUKie-Disabled.ps1, and
   Rollback-NUKie-PR68.ps1 (malformed SHA, unauthorized S4U drill, constrained rollback destination,
   fail-closed port timeout).
#>
[CmdletBinding()]
param(
    [string]$PackageDir = '',
    [string]$FixturePath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($PackageDir)) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $scriptRoot)
    $candidate = Join-Path $repoRoot 'scripts\nukie-pr68-reconcile'
    $PackageDir = if (Test-Path -LiteralPath $candidate -PathType Container) { $candidate } else { $scriptRoot }
}
if ([string]::IsNullOrWhiteSpace($FixturePath)) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $scriptRoot)
    $candidateFix = Join-Path $repoRoot 'tests\fixtures\nukie-disabled-runner-task.sanitized.xml'
    $FixturePath = if (Test-Path -LiteralPath $candidateFix -PathType Leaf) { $candidateFix } else { Join-Path $PackageDir 'nukie-disabled-runner-task.sanitized.xml' }
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("rblvnt-pr69-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null

$passed = 0
$failed = 0

function Assert-True([bool]$cond, [string]$msg) {
    if ($cond) { $script:passed++ }
    else { $script:failed++; Write-Error "FAIL: $msg" -ErrorAction Continue }
}
function Assert-Throws([scriptblock]$sb, [string]$pattern, [string]$msg) {
    try {
        & $sb | Out-Null
        $script:failed++
        Write-Error "FAIL (did not throw): $msg" -ErrorAction Continue
    } catch {
        $errText = $_.Exception.Message
        if ([string]::IsNullOrEmpty($pattern) -or ($errText -match $pattern)) { $script:passed++ }
        else { $script:failed++; Write-Error "FAIL (unexpected '$errText' !~ '$pattern'): $msg" -ErrorAction Continue }
    }
}

try {
    $launcherPath  = Join-Path $PackageDir 'disabled.cjs'
    $reconcilePath = Join-Path $PackageDir 'Reconcile-NUKie-PR68.ps1'
    $verifyPath    = Join-Path $PackageDir 'Verify-NUKie-Disabled.ps1'
    $rollbackPath  = Join-Path $PackageDir 'Rollback-NUKie-PR68.ps1'
    $diagnosePath  = Join-Path $PackageDir 'Diagnose-NUKie-PR68.ps1'

    $approvedLauncherSha = 'ab80e36760c5ce0e53c7224f062c1e95d663e15c1a9284abfe0aa3ca71f55737'

    # --- 1. Static AST, ASCII, and Unchanged Launcher Verification ---
    Assert-True ((Get-FileHash -LiteralPath $launcherPath -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $approvedLauncherSha) 'disabled.cjs SHA-256 unchanged'
    Assert-True (Test-Path -LiteralPath $FixturePath -PathType Leaf) "Sanitized XML fixture present at $FixturePath"

    $asts = @{}
    foreach ($pair in @(
        @('Reconcile', $reconcilePath),
        @('Verify', $verifyPath),
        @('Rollback', $rollbackPath),
        @('Diagnose', $diagnosePath)
    )) {
        $tok = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($pair[1], [ref]$tok, [ref]$errs)
        Assert-True ($errs.Count -eq 0) "PS 5.1 AST clean: $($pair[0])"
        $asts[$pair[0]] = $ast
        $bytes = [System.IO.File]::ReadAllBytes($pair[1])
        Assert-True (@($bytes | Where-Object { $_ -gt 127 }).Count -eq 0) "Pure 7-bit ASCII: $($pair[0])"
    }

    # Static AST proof: Reconcile-NUKie-PR68.ps1 contains ZERO scheduled-task mutation commands
    $prohibitedTaskCmds = @('Register-ScheduledTask','Set-ScheduledTask','Disable-ScheduledTask','Enable-ScheduledTask','Start-ScheduledTask','Stop-ScheduledTask','schtasks','schtasks.exe')
    $foundTaskMutCmds = @($asts['Reconcile'].FindAll({
        param($n)
        if ($n -is [System.Management.Automation.Language.CommandAst]) {
            $cn = $n.GetCommandName()
            return ($null -ne $cn -and ($prohibitedTaskCmds -contains $cn))
        }
        return $false
    }, $true))
    Assert-True ($foundTaskMutCmds.Count -eq 0) "Static AST proof: Reconcile-NUKie-PR68.ps1 has 0 task-mutating command calls (found=$($foundTaskMutCmds.Count))"

    function Get-Fn($ast, $name) {
        $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true) | Select-Object -First 1
        if ($null -eq $fn) { throw "Function $name missing" }
        return $fn.Extent.Text
    }

    # Load diagnostic functions cleanly (without executing top-level script)
    foreach ($fnName in @('Format-SanitizedSid','Get-AstFunctionText','Test-IsAccessDeniedException','Invoke-NukieDiagnosticSuite')) {
        Invoke-Expression (Get-Fn $asts['Diagnose'] $fnName)
    }
    # Load Reconcile production helpers + launcher-only reconciliation entrypoint
    foreach ($fnName in @('Assert-ValidSha256','Assert-ProtectedAuditTokenAcl','Resolve-IdentityToSid','Assert-LeastPrivilegeRunLevel','Assert-ExpectedTaskPrincipal','Assert-ExactDisabledRunnerTaskXml','Resolve-LauncherRollbackDecision','Restore-LauncherFromBackupState','Invoke-LauncherOnlyReconciliation')) {
        Invoke-Expression (Get-Fn $asts['Reconcile'] $fnName)
    }
    # Wrap Restore-LauncherFromBackupState to count actual launcher restore/remove mutations while preserving real behavior
    $realRestoreText = (Get-Fn $asts['Reconcile'] 'Restore-LauncherFromBackupState') -replace 'function Restore-LauncherFromBackupState', 'function Invoke-RealRestoreLauncherFromBackupState'
    Invoke-Expression $realRestoreText
    $script:launcherRestoreCalls = 0
    function Restore-LauncherFromBackupState {
        param(
            [Parameter(Mandatory = $true)][string]$LauncherPath,
            [Parameter(Mandatory = $true)][bool]$ExistedBefore,
            [string]$BackupLauncherPath = '',
            [string]$ExpectedBackupSha256 = '',
            [string]$RunnerAccount = 'rblvnt-runner',
            [switch]$SkipAclLock
        )
        $script:launcherRestoreCalls++
        return (Invoke-RealRestoreLauncherFromBackupState -LauncherPath $LauncherPath -ExistedBefore $ExistedBefore -BackupLauncherPath $BackupLauncherPath -ExpectedBackupSha256 $ExpectedBackupSha256 -RunnerAccount $RunnerAccount -SkipAclLock:$SkipAclLock)
    }
    # Load rollback + verify helpers for fail-fast preservation checks
    Invoke-Expression (Get-Fn $asts['Rollback'] 'Resolve-ConstrainedBackupFile')
    Invoke-Expression (Get-Fn $asts['Rollback'] 'Resolve-ManualLauncherRollbackDecision')
    Invoke-Expression (Get-Fn $asts['Rollback'] 'Invoke-ManualBackupRestore')
    Invoke-Expression (Get-Fn $asts['Verify'] 'Test-LoopbackPortClosed')

    # --- 2. Build Isolated Temp Host Fixtures for Complete Diagnostic Path ---
    $mockCodeRoot   = Join-Path $tmpRoot 'opt\rblvnt-release-runner'
    $mockScriptsDir = Join-Path $mockCodeRoot 'scripts'
    $mockDataRoot   = Join-Path $tmpRoot 'ProgramData\rblvnt-release-runner'
    $mockSecretsDir = Join-Path $mockDataRoot 'secrets'
    New-Item -ItemType Directory -Path $mockScriptsDir -Force | Out-Null
    New-Item -ItemType Directory -Path $mockSecretsDir -Force | Out-Null
    $mockDbFile    = Join-Path $mockDataRoot 'state.sqlite'
    $mockTokenFile = Join-Path $mockSecretsDir 'lab-audit-token.txt'
    [System.IO.File]::WriteAllText($mockDbFile, 'SQLITE_MOCK', $utf8NoBom)
    [System.IO.File]::WriteAllText($mockTokenFile, ('t' * 64), $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $mockCodeRoot 'disabled.cjs'), '// old launcher bytes', $utf8NoBom)

    $pins = @{
        'release-dispatcher.mjs'      = '67fdad5f2548a8f80c691b0c6affffba464beffaaeb9a9bfe2dc58c432289fb7'
        'release-identities.mjs'      = '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'
        'release-credentials.mjs'     = 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'
        'release-adapters.mjs'        = '9cd23d75fa999f263caad40620aa259336751302c10011cb47d8a86f07877319'
        'release-runner.mjs'          = 'f9e7b610619864425f2c8a7e84678f70024dff465cb604fb0378e769a9f057c8'
        'release-bootstrap-specs.mjs' = 'd5c19030c5c41bebf0e309715b3a13db5c2c50329c40955bbec1d99ed3905433'
        'release-runner-cli.mjs'      = 'a20a829a52eea9370678c6b495198724316819d24356880acd303523f7153f04'
    }
    foreach ($fn in $pins.Keys) {
        [System.IO.File]::WriteAllText((Join-Path $mockScriptsDir $fn), "// mock $fn", $utf8NoBom)
    }

    $fixtureXml = [System.IO.File]::ReadAllText($FixturePath, [System.Text.Encoding]::UTF8)
    # Build compliant NUKIE XML matching Sergio's verified live task (unquoted disabled.cjs + WorkingDirectory + numeric SID + omitted RunLevel)
    $compliantXml = $fixtureXml.Replace(
        '<Arguments>"C:\opt\rblvnt-release-runner\disabled.js" "C:\ProgramData\rblvnt-release-runner\state.sqlite"</Arguments>',
        "<Arguments>C:\opt\rblvnt-release-runner\disabled.cjs C:\ProgramData\rblvnt-release-runner\state.sqlite</Arguments>`n      <WorkingDirectory>C:\opt\rblvnt-release-runner</WorkingDirectory>"
    )
    $runnerSid = 'S-1-5-21-0000000000-0000000000-0000000000-1005'
    $sysSid    = 'S-1-5-18'
    $mockResolver = {
        param([string]$ident)
        switch -Regex ($ident.Trim()) {
            '^S-1-5-21-0000000000-0000000000-0000000000-1005$' { return $runnerSid }
            '^(NUKIE\\)?rblvnt-runner$'                        { return $runnerSid }
            '^(S-1-5-18|NT AUTHORITY\\SYSTEM|SYSTEM)$'         { return $sysSid }
            default                                            { throw "IdentityNotMapped: $ident" }
        }
    }

    # Spy wrappers to prove ZERO scheduled-task mutation calls can occur during reconciliation or launcher rollback
    $script:taskMutationCalls = 0
    function Register-ScheduledTask { $script:taskMutationCalls++; throw 'FORBIDDEN_TASK_MUTATION: Register-ScheduledTask called' }
    function Set-ScheduledTask      { $script:taskMutationCalls++; throw 'FORBIDDEN_TASK_MUTATION: Set-ScheduledTask called' }
    function Disable-ScheduledTask  { $script:taskMutationCalls++; throw 'FORBIDDEN_TASK_MUTATION: Disable-ScheduledTask called' }
    function Enable-ScheduledTask   { $script:taskMutationCalls++; throw 'FORBIDDEN_TASK_MUTATION: Enable-ScheduledTask called' }
    function Start-ScheduledTask    { $script:taskMutationCalls++; throw 'FORBIDDEN_TASK_MUTATION: Start-ScheduledTask called' }
    function Stop-ScheduledTask     { $script:taskMutationCalls++; throw 'FORBIDDEN_TASK_MUTATION: Stop-ScheduledTask called' }

    # Shadow Get-Acl in current test scope for isolated ACL validation
    $script:mockTokenAcl = [pscustomobject]@{
        AreAccessRulesProtected = $true
        Access = @(
            [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = 'BUILTIN\Administrators' }; FileSystemRights = [Security.AccessControl.FileSystemRights]::FullControl; AccessControlType = [Security.AccessControl.AccessControlType]::Allow; IsInherited = $false },
            [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = 'NT AUTHORITY\SYSTEM' }; FileSystemRights = [Security.AccessControl.FileSystemRights]::FullControl; AccessControlType = [Security.AccessControl.AccessControlType]::Allow; IsInherited = $false },
            [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = 'rblvnt-runner' }; FileSystemRights = [Security.AccessControl.FileSystemRights]::Read; AccessControlType = [Security.AccessControl.AccessControlType]::Allow; IsInherited = $false }
        )
    }
    function Get-Acl { param([string]$LiteralPath) return $script:mockTokenAcl }

    # --- 3. Diagnostic Happy Path against Compliant NUKIE Task XML ---
    $happyOverrides = @{
        IsAdmin                  = $true
        CodeRoot                 = $mockCodeRoot
        DataRoot                 = $mockDataRoot
        NodeExists               = $true
        SkipNodeManifestCli      = $true
        GetAuthenticodeSignature = { param($p) [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=OpenJS Foundation' } } }
        GetNodeVersion           = { param($p) 'v24.12.0' }
        GetFileHash              = { param($p) $l = [IO.Path]::GetFileName($p); if ($pins.ContainsKey($l)) { return $pins[$l] }; return (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
        ResolveSid               = $mockResolver
        GetScheduledTask         = { param($n) [pscustomobject]@{ TaskName = $n; State = 'Disabled'; Principal = [pscustomobject]@{ UserId = 'rblvnt-runner'; LogonType = 'S4U'; RunLevel = 'Limited' } } }
        ExportScheduledTask      = { param($n) $compliantXml }
        GetActiveListeners       = { ,([System.Net.IPEndPoint[]]@()) }
        ProbeConnect             = { param($p,$t) [pscustomobject]@{ timedOut = $false; connected = $false; connectionRefused = $true } }
    }

    $repHappy = Invoke-NukieDiagnosticSuite -ExpectedLauncherSha256 $approvedLauncherSha -PackageDir $PackageDir -HostOverrides $happyOverrides
    Assert-True ($repHappy.overallStatus -eq 'READY_FOR_RECONCILE_DRY_RUN') "Happy diagnostic overallStatus=$($repHappy.overallStatus)"
    Assert-True ($repHappy.counts.fail -eq 0 -and $repHappy.counts.blocked -eq 0) "Happy diagnostic has 0 FAIL and 0 BLOCKED (fail=$($repHappy.counts.fail), blocked=$($repHappy.counts.blocked))"
    Assert-True (($repHappy.checks | Where-Object { $_.id -eq 'task.principal_sid_s4u_runlevel' }).status -eq 'PASS') 'Happy diagnostic: SID + S4U + omitted XML RunLevel/live Limited passed'
    Assert-True (($repHappy.checks | Where-Object { $_.id -eq 'task.actions_and_args' }).status -eq 'PASS') 'Happy diagnostic: compliant disabled.cjs + WorkingDirectory passed'
    Assert-True (($repHappy.checks | Where-Object { $_.id -eq 'task.approved_compliance_check' }).status -eq 'PASS') 'Happy diagnostic: unmodified task passed Assert-ExactDisabledRunnerTaskXml'
    Assert-True ($repHappy.classifications.DEFERRED_REQUIRES_EXECUTION -eq 4) 'Happy diagnostic reports all 4 execution-only deferred checks'
    $happyJson = $repHappy | ConvertTo-Json -Depth 6
    Assert-True ($happyJson -notmatch '0000000000-0000000000-0000000000' -and $happyJson -match 'S-1-5-21-\[REDACTED\]-1005') 'Diagnostic redacts machine SID domain prefix in JSON output'

    # Diagnostic noncompliant fixture (disabled.js) must report FAIL without recommending task mutation
    $nonCompDiagOverrides = $happyOverrides.Clone()
    $nonCompDiagOverrides['ExportScheduledTask'] = { param($n) $fixtureXml }
    $repNonCompDiag = Invoke-NukieDiagnosticSuite -ExpectedLauncherSha256 $approvedLauncherSha -PackageDir $PackageDir -HostOverrides $nonCompDiagOverrides
    Assert-True (($repNonCompDiag.checks | Where-Object { $_.id -eq 'task.actions_and_args' }).status -eq 'FAIL') 'Diagnostic flags noncompliant disabled.js task as FAIL'
    Assert-True (($repNonCompDiag.checks | Where-Object { $_.id -eq 'task.approved_compliance_check' }).status -eq 'FAIL') 'Diagnostic compliance check flags noncompliant disabled.js task as FAIL'

    # --- 3B. Launcher-Only Reconciliation & Zero-Task-Mutation Regression Coverage ---
    $recCodeRoot = Join-Path $tmpRoot 'rec_host\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $recCodeRoot -Force | Out-Null
    $recLauncher = Join-Path $recCodeRoot 'disabled.cjs'
    $origLauncherContent = '// original pre-PR68 launcher content'
    [System.IO.File]::WriteAllText($recLauncher, $origLauncherContent, $utf8NoBom)
    $origLauncherSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant()

    $compliantTaskObj = [pscustomobject]@{
        TaskName  = 'RBLVNT-Disabled-Runner'
        State     = 'Disabled'
        Principal = [pscustomobject]@{ UserId = 'rblvnt-runner'; LogonType = 'S4U'; RunLevel = 'Limited' }
    }
    $recBaseOverrides = @{
        SkipAdminCheck          = $true
        SkipRuntimeAndPinChecks = $true
        SkipAclLock             = $true
        ResolveSid              = $mockResolver
        GetScheduledTask        = { param($n) $compliantTaskObj }
        ExportScheduledTask     = { param($n) $compliantXml }
        RunCheckConfig          = { param($n,$l,$d) [pscustomobject]@{ exitCode = 0; output = '{"ok":true,"enabled":false,"durableState":true,"providersConfigured":false}' } }
    }

    # 3B.1 Compliant task + DryRun: 0 launcher writes, 0 task mutation calls
    $script:taskMutationCalls = 0
    $dryRes = Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath -DryRun `
        -CodeRoot $recCodeRoot -LauncherPath $recLauncher -AuditTokenPath $mockTokenFile -HostOverrides $recBaseOverrides
    Assert-True ($dryRes.ok -and $dryRes.dryRun -and $dryRes.taskCompliant -and (-not $dryRes.launcherModified) -and (-not $dryRes.taskModified)) 'Reconcile DryRun passes on compliant task with zero mutations'
    Assert-True ($script:taskMutationCalls -eq 0) 'Reconcile DryRun performed 0 scheduled-task mutation calls'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Reconcile DryRun left existing launcher untouched'

    # 3B.2 Compliant task + Successful launcher-only installation: 0 task mutation calls
    $script:taskMutationCalls = 0
    $instRes = Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
        -CodeRoot $recCodeRoot -LauncherPath $recLauncher -AuditTokenPath $mockTokenFile -HostOverrides $recBaseOverrides
    Assert-True ($instRes.ok -and (-not $instRes.dryRun) -and $instRes.launcherModified -and (-not $instRes.taskModified)) 'Reconcile live install succeeded in launcher-only mode (taskModified=False)'
    Assert-True ($script:taskMutationCalls -eq 0) 'Reconcile live install performed 0 scheduled-task mutation calls on compliant task'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $approvedLauncherSha) 'Reconcile live install wrote exact approved disabled.cjs SHA-256'
    $instManifest = [System.IO.File]::ReadAllText((Join-Path $instRes.backupDir 'backup-manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($instManifest.schemaVersion -eq 2 -and $instManifest.reconciliationScope -eq 'launcher-only' -and $instManifest.launcherMutationState -eq 'completed' -and ($instManifest.launcherModified -is [bool]) -and $instManifest.launcherModified -and ($instManifest.taskModified -is [bool]) -and (-not $instManifest.taskModified)) 'Backup manifest schema v2 records launcherMutationState=completed, launcherModified=True, taskModified=False'

    # 3B.3 Manual rollback on launcher-only backup manifest: restores launcher, 0 task mutation calls
    $manualApplyTaskCalls = 0
    $manualVerifyRoCalls = 0
    $manRbRes = Invoke-ManualBackupRestore -BackupDir $instRes.backupDir -ApprovedLauncherPath $recLauncher -SkipAclLock `
        -ApplyTaskXml { param($x) $script:manualApplyTaskCalls++; throw 'FORBIDDEN_MANUAL_TASK_MUTATION' } `
        -VerifyTaskReadOnly { $script:manualVerifyRoCalls++ }
    Assert-True ($manRbRes.ok -and $manRbRes.launcherModified -and (-not $manRbRes.taskModified) -and $manRbRes.taskAction -eq 'skipped_not_modified') 'Manual rollback skipped task restoration for taskModified=False manifest'
    Assert-True ($manualApplyTaskCalls -eq 0 -and $manualVerifyRoCalls -eq 1) "Manual rollback invoked 0 task mutations and 1 read-only task check (apply=$manualApplyTaskCalls, ro=$manualVerifyRoCalls)"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Manual rollback restored exact original launcher SHA-256'

    # 3B.4 Case 4: Successful replacement followed by validation failure (existedBefore=true): restores original, 0 task mutations
    $failCheckOverrides = $recBaseOverrides.Clone()
    $failCheckOverrides['RunCheckConfig'] = { param($n,$l,$d) [pscustomobject]@{ exitCode = 1; output = '{"ok":false,"error":"simulated_postcheck_failure"}' } }
    $script:taskMutationCalls = 0
    $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $recCodeRoot -LauncherPath $recLauncher -AuditTokenPath $mockTokenFile -HostOverrides $failCheckOverrides
    } 'simulated_postcheck_failure' 'Case 4a: Reconcile automatic rollback rethrows primary post-install failure'
    Assert-True ($script:taskMutationCalls -eq 0 -and $script:launcherRestoreCalls -eq 1) "Case 4a: Automatic rollback invoked 1 launcher restore and 0 task mutations (restore=$($script:launcherRestoreCalls), task=$($script:taskMutationCalls))"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Case 4a: Automatic launcher rollback restored exact original launcher bytes'

    # 3B.5 Case 4b: Successful initial install followed by validation failure (existedBefore=false): removes new launcher, 0 task mutations
    $freshCodeRoot = Join-Path $tmpRoot 'rec_fresh\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $freshCodeRoot -Force | Out-Null
    $freshLauncher = Join-Path $freshCodeRoot 'disabled.cjs'
    $script:taskMutationCalls = 0
    $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $freshCodeRoot -LauncherPath $freshLauncher -AuditTokenPath $mockTokenFile -HostOverrides $failCheckOverrides
    } 'simulated_postcheck_failure' 'Case 4b: Reconcile automatic rollback (existedBefore=false) rethrows primary failure'
    Assert-True ($script:taskMutationCalls -eq 0 -and $script:launcherRestoreCalls -eq 1) "Case 4b: Automatic rollback invoked 1 launcher removal and 0 task mutations (restore=$($script:launcherRestoreCalls), task=$($script:taskMutationCalls))"
    Assert-True (-not (Test-Path -LiteralPath $freshLauncher)) 'Case 4b: Automatic launcher rollback removed newly installed launcher when none existed before'

    # --- 3C. Failure-Injection Durability Matrix (Cases 1, 2, 3, 5, 6) ---

    # Case 1: Failure BEFORE replacement (staging fails; launcherMutationState=not_attempted) -> 0 restore writes, 0 task mutations
    $fi1Root = Join-Path $tmpRoot 'fi1_pre_replace\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi1Root -Force | Out-Null
    $fi1Launcher = Join-Path $fi1Root 'disabled.cjs'
    [System.IO.File]::WriteAllText($fi1Launcher, $origLauncherContent, $utf8NoBom)
    $fi1Overrides = $recBaseOverrides.Clone()
    $fi1Overrides['WriteStagingFile'] = { param($sp,$b) throw 'simulated_pre_replace_staging_error' }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi1Root -LauncherPath $fi1Launcher -AuditTokenPath $mockTokenFile -HostOverrides $fi1Overrides
    } 'simulated_pre_replace_staging_error' 'Case 1: Failure before replacement rethrows staging error'
    Assert-True ($script:launcherRestoreCalls -eq 0 -and $script:taskMutationCalls -eq 0) "Case 1: Failure before replacement performed 0 launcher restores and 0 task mutations (restore=$($script:launcherRestoreCalls), task=$($script:taskMutationCalls))"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $fi1Launcher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Case 1: Original launcher remained untouched'
    $fi1BakDir = (Get-ChildItem -LiteralPath $fi1Root -Directory -Filter 'backup-launcher-pr68-*' | Select-Object -First 1).FullName
    $fi1Man = [System.IO.File]::ReadAllText((Join-Path $fi1BakDir 'backup-manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($fi1Man.launcherMutationState -eq 'not_attempted' -and (-not $fi1Man.launcherModified) -and (-not $fi1Man.taskModified)) 'Case 1: Manifest records launcherMutationState=not_attempted and launcherModified=False'
    $fi1ManRbTask = 0
    $fi1ManRb = Invoke-ManualBackupRestore -BackupDir $fi1BakDir -ApprovedLauncherPath $fi1Launcher -SkipAclLock -ApplyTaskXml { param($x) $script:fi1ManRbTask++ }
    Assert-True ($fi1ManRb.launcherAction -eq 'skipped_not_modified' -and $fi1ManRb.taskAction -eq 'skipped_not_modified' -and $fi1ManRbTask -eq 0) 'Case 1: Manual rollback on not_attempted manifest skips both launcher and task'

    # Case 2: Replacement failure with original launcher intact -> indeterminate verified intact -> 0 restore writes, 0 task mutations
    $fi2Root = Join-Path $tmpRoot 'fi2_replace_intact\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi2Root -Force | Out-Null
    $fi2Launcher = Join-Path $fi2Root 'disabled.cjs'
    [System.IO.File]::WriteAllText($fi2Launcher, $origLauncherContent, $utf8NoBom)
    $fi2Overrides = $recBaseOverrides.Clone()
    $fi2Overrides['ReplaceLauncher'] = { param($sp,$lp,$pt,$ex) throw 'simulated_replace_sharing_violation' }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi2Root -LauncherPath $fi2Launcher -AuditTokenPath $mockTokenFile -HostOverrides $fi2Overrides
    } 'simulated_replace_sharing_violation' 'Case 2: Replacement failure with intact original rethrows replacement error'
    Assert-True ($script:launcherRestoreCalls -eq 0 -and $script:taskMutationCalls -eq 0) "Case 2: Replacement failure with intact original performed 0 unnecessary restores and 0 task mutations (restore=$($script:launcherRestoreCalls), task=$($script:taskMutationCalls))"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $fi2Launcher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Case 2: Original launcher SHA-256 confirmed intact'
    $fi2BakDir = (Get-ChildItem -LiteralPath $fi2Root -Directory -Filter 'backup-launcher-pr68-*' | Select-Object -First 1).FullName
    $fi2Man = [System.IO.File]::ReadAllText((Join-Path $fi2BakDir 'backup-manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($fi2Man.launcherMutationState -eq 'indeterminate' -and (-not $fi2Man.launcherModified) -and (-not $fi2Man.taskModified)) 'Case 2: Manifest records launcherMutationState=indeterminate and launcherModified=False'
    $fi2ManRbTask = 0
    $fi2ManRb = Invoke-ManualBackupRestore -BackupDir $fi2BakDir -ApprovedLauncherPath $fi2Launcher -SkipAclLock -ApplyTaskXml { param($x) $script:fi2ManRbTask++ }
    Assert-True ($fi2ManRb.launcherAction -eq 'skipped_original_intact' -and $fi2ManRb.taskAction -eq 'skipped_not_modified' -and $fi2ManRbTask -eq 0) 'Case 2: Manual rollback on indeterminate manifest verifies original intact and skips write'

    # Case 3: Failed initial installation with NO previous launcher -> absent verified -> 0 restore/remove writes, 0 task mutations
    $fi3Root = Join-Path $tmpRoot 'fi3_init_fail\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi3Root -Force | Out-Null
    $fi3Launcher = Join-Path $fi3Root 'disabled.cjs'
    $fi3Overrides = $recBaseOverrides.Clone()
    $fi3Overrides['ReplaceLauncher'] = { param($sp,$lp,$pt,$ex) throw 'simulated_initial_move_failure' }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi3Root -LauncherPath $fi3Launcher -AuditTokenPath $mockTokenFile -HostOverrides $fi3Overrides
    } 'simulated_initial_move_failure' 'Case 3: Failed initial install rethrows move error'
    Assert-True ($script:launcherRestoreCalls -eq 0 -and $script:taskMutationCalls -eq 0 -and (-not (Test-Path -LiteralPath $fi3Launcher))) "Case 3: Failed initial install performed 0 restore writes, 0 task mutations, target absent (restore=$($script:launcherRestoreCalls))"
    $fi3BakDir = (Get-ChildItem -LiteralPath $fi3Root -Directory -Filter 'backup-launcher-pr68-*' | Select-Object -First 1).FullName
    $fi3ManRbTask = 0
    $fi3ManRb = Invoke-ManualBackupRestore -BackupDir $fi3BakDir -ApprovedLauncherPath $fi3Launcher -SkipAclLock -ApplyTaskXml { param($x) $script:fi3ManRbTask++ }
    Assert-True ($fi3ManRb.launcherAction -eq 'skipped_already_absent' -and $fi3ManRb.taskAction -eq 'skipped_not_modified' -and $fi3ManRbTask -eq 0) 'Case 3: Manual rollback on failed initial install confirms absent and skips mutation'

    # Case 5: Manifest persistence failure AFTER replacement (live auto-rollback + post-crash manual recovery)
    $fi5Root = Join-Path $tmpRoot 'fi5_manifest_fail\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi5Root -Force | Out-Null
    $fi5Launcher = Join-Path $fi5Root 'disabled.cjs'
    [System.IO.File]::WriteAllText($fi5Launcher, $origLauncherContent, $utf8NoBom)
    $fi5Overrides = $recBaseOverrides.Clone()
    $fi5Overrides['WriteManifest'] = {
        param($mp,$mo,$stage)
        if ($stage -eq 'completed') { throw 'simulated_manifest_persist_failure_after_replace' }
        [System.IO.File]::WriteAllText($mp, ($mo | ConvertTo-Json -Depth 4), $utf8NoBom)
    }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi5Root -LauncherPath $fi5Launcher -AuditTokenPath $mockTokenFile -HostOverrides $fi5Overrides
    } 'simulated_manifest_persist_failure_after_replace' 'Case 5a: Manifest persistence failure after replacement rethrows error'
    Assert-True ($script:launcherRestoreCalls -eq 1 -and $script:taskMutationCalls -eq 0) "Case 5a: Live auto-rollback restored launcher despite manifest persistence failure with 0 task mutations (restore=$($script:launcherRestoreCalls), task=$($script:taskMutationCalls))"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $fi5Launcher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Case 5a: Original launcher restored cleanly after manifest persistence failure'
    $fi5BakDir = (Get-ChildItem -LiteralPath $fi5Root -Directory -Filter 'backup-launcher-pr68-*' | Select-Object -First 1).FullName
    $fi5ManDisk = [System.IO.File]::ReadAllText((Join-Path $fi5BakDir 'backup-manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($fi5ManDisk.launcherMutationState -eq 'attempted' -and (-not $fi5ManDisk.launcherModified)) 'Case 5a: On-disk manifest preserved pre-replace attempted state for crash recovery'

    # Case 5b: Crash recovery via manual Rollback-NUKie-PR68.ps1 when process died between File.Replace and manifest persist
    Copy-Item -LiteralPath $launcherPath -Destination $fi5Launcher -Force
    $fi5CrashTaskCalls = 0
    $fi5CrashRb = Invoke-ManualBackupRestore -BackupDir $fi5BakDir -ApprovedLauncherPath $fi5Launcher -SkipAclLock -ApplyTaskXml { param($x) $script:fi5CrashTaskCalls++ }
    Assert-True ($fi5CrashRb.ok -and $fi5CrashRb.launcherMutationState -eq 'attempted' -and $fi5CrashRb.launcherAction -eq "restored:$origLauncherSha" -and $fi5CrashRb.taskAction -eq 'skipped_not_modified' -and $fi5CrashTaskCalls -eq 0) 'Case 5b: Crash-recovery manual rollback detected approved launcher under attempted manifest and restored original with 0 task mutations'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $fi5Launcher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Case 5b: Crash-recovery manual rollback restored exact original SHA-256'

    # Case 6: Unexpected launcher states requiring MANUAL INTERVENTION (unknown hash & unexpected missing) -> stop WITHOUT overwriting!
    $fi6Root = Join-Path $tmpRoot 'fi6_unexpected\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi6Root -Force | Out-Null
    $fi6Launcher = Join-Path $fi6Root 'disabled.cjs'
    [System.IO.File]::WriteAllText($fi6Launcher, $origLauncherContent, $utf8NoBom)
    $corruptContent = '// unexpected third-party or corrupted launcher content'
    $fi6Overrides = $recBaseOverrides.Clone()
    $fi6Overrides['ReplaceLauncher'] = {
        param($sp,$lp,$pt,$ex)
        [System.IO.File]::WriteAllText($lp, $corruptContent, $utf8NoBom)
        throw 'simulated_ambiguous_replace_corruption'
    }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi6Root -LauncherPath $fi6Launcher -AuditTokenPath $mockTokenFile -HostOverrides $fi6Overrides
    } 'MANUAL INTERVENTION REQUIRED.*matches neither original.*nor approved' 'Case 6a: Unexpected launcher hash stops and reports MANUAL INTERVENTION REQUIRED'
    Assert-True ($script:launcherRestoreCalls -eq 0 -and $script:taskMutationCalls -eq 0) "Case 6a: Unexpected launcher hash performed 0 overwrite restores and 0 task mutations (restore=$($script:launcherRestoreCalls), task=$($script:taskMutationCalls))"
    $corruptSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $fi6Launcher -Algorithm SHA256).Hash.ToLowerInvariant()
    Assert-True ([System.IO.File]::ReadAllText($fi6Launcher, [System.Text.Encoding]::UTF8) -ceq $corruptContent) 'Case 6a: Unexpected launcher file was NOT overwritten during auto-rollback'
    $fi6BakDir = (Get-ChildItem -LiteralPath $fi6Root -Directory -Filter 'backup-launcher-pr68-*' | Select-Object -First 1).FullName
    $fi6ManTaskCalls = 0
    Assert-Throws {
        Invoke-ManualBackupRestore -BackupDir $fi6BakDir -ApprovedLauncherPath $fi6Launcher -SkipAclLock -ApplyTaskXml { param($x) $script:fi6ManTaskCalls++ }
    } 'MANUAL INTERVENTION REQUIRED.*matches neither original.*nor approved' 'Case 6b: Manual rollback also refuses to overwrite unexpected launcher hash'
    Assert-True ($fi6ManTaskCalls -eq 0 -and ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $fi6Launcher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $corruptSha)) 'Case 6b: Manual rollback preserved unexpected launcher file and performed 0 task mutations'

    # Case 6c: Unexpected missing target when existedBefore=true -> stop WITHOUT blind overwrite
    $fi6MissRoot = Join-Path $tmpRoot 'fi6_missing\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi6MissRoot -Force | Out-Null
    $fi6MissLauncher = Join-Path $fi6MissRoot 'disabled.cjs'
    [System.IO.File]::WriteAllText($fi6MissLauncher, $origLauncherContent, $utf8NoBom)
    $fi6MissOverrides = $recBaseOverrides.Clone()
    $fi6MissOverrides['ReplaceLauncher'] = {
        param($sp,$lp,$pt,$ex)
        Remove-Item -LiteralPath $lp -Force
        throw 'simulated_ambiguous_replace_target_missing'
    }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi6MissRoot -LauncherPath $fi6MissLauncher -AuditTokenPath $mockTokenFile -HostOverrides $fi6MissOverrides
    } 'MANUAL INTERVENTION REQUIRED.*missing' 'Case 6c: Unexpected missing launcher stops and reports MANUAL INTERVENTION REQUIRED'
    Assert-True ($script:launcherRestoreCalls -eq 0 -and $script:taskMutationCalls -eq 0 -and (-not (Test-Path -LiteralPath $fi6MissLauncher))) 'Case 6c: Unexpected missing launcher performed 0 blind restores and 0 task mutations'

    # Case 6d: Unexpected unknown file when existedBefore=false -> manual rollback refuses to delete it
    $fi6UnkNewRoot = Join-Path $tmpRoot 'fi6_unk_new\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $fi6UnkNewRoot -Force | Out-Null
    $fi6UnkNewLauncher = Join-Path $fi6UnkNewRoot 'disabled.cjs'
    $fi6UnkNewOverrides = $recBaseOverrides.Clone()
    $fi6UnkNewOverrides['ReplaceLauncher'] = {
        param($sp,$lp,$pt,$ex)
        [System.IO.File]::WriteAllText($lp, $corruptContent, $utf8NoBom)
        throw 'simulated_ambiguous_initial_install_unknown_file'
    }
    $script:taskMutationCalls = 0; $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $fi6UnkNewRoot -LauncherPath $fi6UnkNewLauncher -AuditTokenPath $mockTokenFile -HostOverrides $fi6UnkNewOverrides
    } 'MANUAL INTERVENTION REQUIRED.*unknown SHA-256' 'Case 6d: Unexpected unknown file on initial install stops and reports MANUAL INTERVENTION REQUIRED'
    Assert-True ($script:launcherRestoreCalls -eq 0 -and $script:taskMutationCalls -eq 0 -and (Test-Path -LiteralPath $fi6UnkNewLauncher)) 'Case 6d: Unexpected unknown file was NOT deleted and performed 0 task mutations'

    # 3B.6 Noncompliant task (disabled.js, wrong WorkingDirectory, elevated RunLevel): stops fail-closed with 0 launcher/backup/task mutations
    $ncCodeRoot = Join-Path $tmpRoot 'rec_noncomp\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $ncCodeRoot -Force | Out-Null
    $ncLauncher = Join-Path $ncCodeRoot 'disabled.cjs'
    [System.IO.File]::WriteAllText($ncLauncher, $origLauncherContent, $utf8NoBom)

    $ncDisabledJsOverrides = $recBaseOverrides.Clone()
    $ncDisabledJsOverrides['ExportScheduledTask'] = { param($n) $fixtureXml }
    $script:taskMutationCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $ncCodeRoot -LauncherPath $ncLauncher -AuditTokenPath $mockTokenFile -HostOverrides $ncDisabledJsOverrides
    } 'noncompliant.*zero task or launcher mutations' 'Noncompliant task (disabled.js) stops fail-closed and reports discrepancy'
    Assert-True ($script:taskMutationCalls -eq 0 -and (@(Get-ChildItem -LiteralPath $ncCodeRoot -Directory -Filter 'backup-launcher-pr68-*').Count -eq 0)) 'Noncompliant task (disabled.js) performed 0 task mutations and created 0 backup dirs'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $ncLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Noncompliant task (disabled.js) left existing launcher untouched'

    $ncWrongWdOverrides = $recBaseOverrides.Clone()
    $ncWrongWdOverrides['ExportScheduledTask'] = { param($n) $compliantXml.Replace('C:\opt\rblvnt-release-runner</WorkingDirectory>', 'C:\Temp</WorkingDirectory>') }
    $script:taskMutationCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $ncCodeRoot -LauncherPath $ncLauncher -AuditTokenPath $mockTokenFile -HostOverrides $ncWrongWdOverrides
    } 'WorkingDirectory validation failed' 'Noncompliant task (wrong WorkingDirectory) stops fail-closed'
    Assert-True ($script:taskMutationCalls -eq 0) 'Noncompliant task (wrong WorkingDirectory) performed 0 task mutations'

    $ncHighRunOverrides = $recBaseOverrides.Clone()
    $ncHighRunOverrides['GetScheduledTask'] = { param($n) [pscustomobject]@{ TaskName = $n; State = 'Disabled'; Principal = [pscustomobject]@{ UserId = 'rblvnt-runner'; LogonType = 'S4U'; RunLevel = 'Highest' } } }
    $script:taskMutationCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $ncCodeRoot -LauncherPath $ncLauncher -AuditTokenPath $mockTokenFile -HostOverrides $ncHighRunOverrides
    } 'noncompliant' 'Noncompliant task (RunLevel=Highest) stops fail-closed'
    Assert-True ($script:taskMutationCalls -eq 0) 'Noncompliant task (RunLevel=Highest) performed 0 task mutations'

    # 3B.7 Manual rollback mutation-tracking edge cases: unmodified skips both; non-Boolean taskModified rejected
    $rbSkipDir = Join-Path $tmpRoot 'rb_skip_both'
    New-Item -ItemType Directory -Path $rbSkipDir -Force | Out-Null
    $rbSkipXml = Join-Path $rbSkipDir 'RBLVNT-Disabled-Runner.xml'
    [System.IO.File]::WriteAllText($rbSkipXml, $compliantXml, $utf8NoBom)
    $rbSkipXmlSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $rbSkipXml -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText((Join-Path $rbSkipDir 'backup-manifest.json'), (@{
        schemaVersion = 2; taskName = 'RBLVNT-Disabled-Runner'; launcherPath = $ncLauncher;
        launcherExistedBefore = $false; launcherBackupFile = $null; launcherBackupSha256 = $null;
        taskXmlBackupFile = 'RBLVNT-Disabled-Runner.xml'; taskXmlBackupSha256 = $rbSkipXmlSha;
        launcherModified = $false; taskModified = $false
    } | ConvertTo-Json), $utf8NoBom)
    $skipApplyCalls = 0
    $skipRes = Invoke-ManualBackupRestore -BackupDir $rbSkipDir -ApprovedLauncherPath $ncLauncher -SkipAclLock -ApplyTaskXml { param($x) $script:skipApplyCalls++ }
    Assert-True ($skipRes.launcherAction -eq 'skipped_not_modified' -and $skipRes.taskAction -eq 'skipped_not_modified' -and $skipApplyCalls -eq 0 -and (Test-Path -LiteralPath $ncLauncher)) 'Manual rollback skips both launcher and task when neither was modified'

    $rbBadBoolDir = Join-Path $tmpRoot 'rb_bad_bool'
    New-Item -ItemType Directory -Path $rbBadBoolDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $rbBadBoolDir 'RBLVNT-Disabled-Runner.xml'), $compliantXml, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $rbBadBoolDir 'backup-manifest.json'), (@{
        schemaVersion = 2; taskName = 'RBLVNT-Disabled-Runner'; launcherPath = $ncLauncher;
        launcherExistedBefore = $false; taskXmlBackupFile = 'RBLVNT-Disabled-Runner.xml'; taskXmlBackupSha256 = $rbSkipXmlSha;
        launcherModified = $true; taskModified = 'false'
    } | ConvertTo-Json), $utf8NoBom)
    Assert-Throws { Invoke-ManualBackupRestore -BackupDir $rbBadBoolDir -ApprovedLauncherPath $ncLauncher -SkipAclLock } 'taskModified.*actual Boolean' 'Manual rollback rejects string taskModified before mutation'

    # 3B.8 Safe staging, automatic rollback, and manual rollback for BOTH updated PR #73 scripts (release-dispatcher.mjs & release-adapters.mjs) + disabled.cjs
    $repoScriptsDir = Join-Path (Split-Path -Parent (Split-Path -Parent $PackageDir)) 'scripts'
    $stCodeRoot   = Join-Path $tmpRoot 'st_host\rblvnt-release-runner'
    $stScriptsDir = Join-Path $stCodeRoot 'scripts'
    New-Item -ItemType Directory -Path $stScriptsDir -Force | Out-Null
    $stLauncher = Join-Path $stCodeRoot 'disabled.cjs'
    [System.IO.File]::WriteAllText($stLauncher, $origLauncherContent, $utf8NoBom)
    $oldDispContent = '// prior PR #68 release-dispatcher.mjs'
    $oldAdapContent = '// prior PR #68 release-adapters.mjs'
    $stDispTarget = Join-Path $stScriptsDir 'release-dispatcher.mjs'
    $stAdapTarget = Join-Path $stScriptsDir 'release-adapters.mjs'
    [System.IO.File]::WriteAllText($stDispTarget, $oldDispContent, $utf8NoBom)
    [System.IO.File]::WriteAllText($stAdapTarget, $oldAdapContent, $utf8NoBom)
    $oldDispSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stDispTarget -Algorithm SHA256).Hash.ToLowerInvariant()
    $oldAdapSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stAdapTarget -Algorithm SHA256).Hash.ToLowerInvariant()

    # DryRun with -SourceScriptsDir leaves both target scripts and launcher untouched
    $script:taskMutationCalls = 0
    $stDry = Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
        -SourceScriptsDir $repoScriptsDir -DryRun -CodeRoot $stCodeRoot -LauncherPath $stLauncher -AuditTokenPath $mockTokenFile -HostOverrides $recBaseOverrides
    Assert-True ($stDry.ok -and $stDry.dryRun -and (-not $stDry.scriptsModified) -and (-not $stDry.launcherModified) -and (-not $stDry.taskModified)) 'Staged-scripts DryRun succeeds with zero mutations'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stDispTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $oldDispSha) 'Staged-scripts DryRun left release-dispatcher.mjs untouched'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stAdapTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $oldAdapSha) 'Staged-scripts DryRun left release-adapters.mjs untouched'

    # Live staged install updates BOTH changed .mjs scripts + disabled.cjs with 0 task mutations and records stagedScripts in manifest
    $script:taskMutationCalls = 0
    $stInst = Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
        -SourceScriptsDir $repoScriptsDir -CodeRoot $stCodeRoot -LauncherPath $stLauncher -AuditTokenPath $mockTokenFile -HostOverrides $recBaseOverrides
    Assert-True ($stInst.ok -and $stInst.reconciliationScope -eq 'launcher-and-scripts' -and $stInst.scriptsModified -and $stInst.launcherModified -and (-not $stInst.taskModified) -and $script:taskMutationCalls -eq 0) 'Staged-scripts live install updated both scripts + launcher with 0 task mutations'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stDispTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $pins['release-dispatcher.mjs']) 'Staged-scripts live install wrote exact PR #73 release-dispatcher.mjs SHA-256'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stAdapTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $pins['release-adapters.mjs']) 'Staged-scripts live install wrote exact PR #73 release-adapters.mjs SHA-256'
    $stMan = [System.IO.File]::ReadAllText((Join-Path $stInst.backupDir 'backup-manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    Assert-True ($stMan.reconciliationScope -eq 'launcher-and-scripts' -and @($stMan.stagedScripts).Count -eq 2 -and $stMan.stagedScripts[0].modified -and $stMan.stagedScripts[1].modified) 'Staged-scripts manifest records both modified scripts with completed state'

    # Manual rollback restores BOTH changed .mjs scripts AND disabled.cjs with 0 task mutations
    $stRbTaskCalls = 0
    $stRbRoCalls = 0
    $stRbRes = Invoke-ManualBackupRestore -BackupDir $stInst.backupDir -ApprovedLauncherPath $stLauncher -ApprovedScriptsDir $stScriptsDir -SkipAclLock `
        -ApplyTaskXml { param($x) $script:stRbTaskCalls++; throw 'FORBIDDEN_TASK_MUT' } `
        -VerifyTaskReadOnly { $script:stRbRoCalls++ }
    Assert-True ($stRbRes.ok -and $stRbTaskCalls -eq 0 -and $stRbRoCalls -eq 1 -and $stRbRes.taskAction -eq 'skipped_not_modified') 'Manual rollback restored staged scripts + launcher with 0 task mutations'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Manual rollback restored original disabled.cjs'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stDispTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $oldDispSha) 'Manual rollback restored original release-dispatcher.mjs'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stAdapTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $oldAdapSha) 'Manual rollback restored original release-adapters.mjs'

    # Automatic rollback on post-install failure restores BOTH staged scripts AND disabled.cjs with 0 task mutations
    $script:taskMutationCalls = 0
    $script:launcherRestoreCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -SourceScriptsDir $repoScriptsDir -CodeRoot $stCodeRoot -LauncherPath $stLauncher -AuditTokenPath $mockTokenFile -HostOverrides $failCheckOverrides
    } 'simulated_postcheck_failure' 'Staged-scripts post-install failure triggers automatic rollback and rethrows'
    Assert-True ($script:taskMutationCalls -eq 0 -and $script:launcherRestoreCalls -eq 3) "Staged-scripts auto-rollback restored launcher + 2 scripts (calls=$($script:launcherRestoreCalls)) with 0 task mutations"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Staged-scripts auto-rollback restored original disabled.cjs'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stDispTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $oldDispSha) 'Staged-scripts auto-rollback restored original release-dispatcher.mjs'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $stAdapTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $oldAdapSha) 'Staged-scripts auto-rollback restored original release-adapters.mjs'

    # Manual rollback rejects non-allowlisted script name in stagedScripts before any mutation
    $stBadDir = Join-Path $tmpRoot 'st_bad_allowlist'
    New-Item -ItemType Directory -Path $stBadDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $stInst.backupDir 'RBLVNT-Disabled-Runner.xml') -Destination $stBadDir -Force
    $stBadXmlSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath (Join-Path $stBadDir 'RBLVNT-Disabled-Runner.xml') -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText((Join-Path $stBadDir 'backup-manifest.json'), (@{
        schemaVersion = 2; taskName = 'RBLVNT-Disabled-Runner'; launcherPath = $stLauncher;
        launcherExistedBefore = $false; launcherBackupFile = $null; launcherBackupSha256 = $null;
        taskXmlBackupFile = 'RBLVNT-Disabled-Runner.xml'; taskXmlBackupSha256 = $stBadXmlSha;
        launcherMutationState = 'not_attempted'; launcherModified = $false; taskModified = $false;
        stagedScripts = @(@{ name = 'release-runner.mjs'; targetPath = (Join-Path $stScriptsDir 'release-runner.mjs'); backupFile = 'release-runner.mjs.bak'; backupSha256 = $pins['release-runner.mjs']; approvedSha256 = $pins['release-runner.mjs']; modified = $true; mutationState = 'completed' })
    } | ConvertTo-Json -Depth 6), $utf8NoBom)
    Assert-Throws { Invoke-ManualBackupRestore -BackupDir $stBadDir -ApprovedLauncherPath $stLauncher -ApprovedScriptsDir $stScriptsDir -SkipAclLock } 'not in allowlist' 'Manual rollback rejects non-allowlisted script name before mutation'

    # --- 4. Multi-Failure Single-Pass Collection Test (6+ Simultaneous Failures + Permission Block) ---
    $script:mockTokenAcl = [pscustomobject]@{
        AreAccessRulesProtected = $false
        Access = @(
            [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = 'BUILTIN\Administrators' }; FileSystemRights = [Security.AccessControl.FileSystemRights]::FullControl; AccessControlType = [Security.AccessControl.AccessControlType]::Allow; IsInherited = $false },
            [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = 'rblvnt-runner' }; FileSystemRights = [Security.AccessControl.FileSystemRights]::Modify; AccessControlType = [Security.AccessControl.AccessControlType]::Allow; IsInherited = $false }
        )
    }
    $badPins = $pins.Clone()
    $badPins['release-runner.mjs'] = ('f' * 64)
    $multiFailOverrides = @{
        IsAdmin                  = $false
        CodeRoot                 = $mockCodeRoot
        DataRoot                 = $mockDataRoot
        NodeExists               = $true
        SkipNodeManifestCli      = $true
        GetAuthenticodeSignature = { param($p) [pscustomobject]@{ Status = 'HashMismatch'; SignerCertificate = $null } }
        GetNodeVersion           = { param($p) 'v20.11.0' }
        GetFileHash              = { param($p) $l = [IO.Path]::GetFileName($p); if ($badPins.ContainsKey($l)) { return $badPins[$l] }; return ('0' * 64) }
        ResolveSid               = $mockResolver
        GetScheduledTask         = { param($n) [pscustomobject]@{ TaskName = $n; State = 'Ready'; Principal = [pscustomobject]@{ UserId = 'NT AUTHORITY\SYSTEM'; LogonType = 'InteractiveToken'; RunLevel = 'Highest' } } }
        ExportScheduledTask      = { param($n) $fixtureXml.Replace('<Enabled>false</Enabled>', '<Enabled>true</Enabled>') }
        GetActiveListeners       = { ,([System.Net.IPEndPoint[]]@(New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Loopback, 8788))) }
        ProbeConnect             = { param($p,$t) [pscustomobject]@{ timedOut = $false; connected = $true; connectionRefused = $false } }
    }

    $repMulti = Invoke-NukieDiagnosticSuite -ExpectedLauncherSha256 ('0' * 64) -PackageDir $PackageDir -HostOverrides $multiFailOverrides
    Assert-True ($repMulti.overallStatus -eq 'FAIL') 'Multi-failure diagnostic reports overallStatus=FAIL'
    Assert-True ($repMulti.counts.fail -ge 8) "Multi-failure collected >=8 FAIL checks in ONE pass (got $($repMulti.counts.fail))"
    Assert-True ($repMulti.counts.blocked -ge 1) "Multi-failure also collected BLOCKED env.admin in same pass (got $($repMulti.counts.blocked))"
    Assert-True ($repMulti.counts.total -eq $repHappy.counts.total) 'Multi-failure executed every single check without early abort'
    foreach ($mustFailId in @(
        'package.source_launcher_sha',
        'runtime.node24',
        'code.runner_7_pins',
        'code.manifest6',
        'fs.audit_token_acl',
        'task.disabled_state',
        'task.principal_sid_s4u_runlevel',
        'task.actions_and_args',
        'task.approved_compliance_check',
        'net.port_8788_closed'
    )) {
        $chk = $repMulti.checks | Where-Object { $_.id -eq $mustFailId }
        Assert-True ($null -ne $chk -and $chk.status -eq 'FAIL') "Multi-failure captured $mustFailId=FAIL in single pass"
    }
    Assert-True (($repMulti.checks | Where-Object { $_.id -eq 'env.admin' }).status -eq 'BLOCKED') 'Multi-failure classified non-admin as BLOCKED/INSUFFICIENT_PERMISSION'
    Assert-True ($repMulti.classifications.SECURITY_VIOLATION -ge 6) 'Multi-failure distinguished SECURITY_VIOLATION findings'
    Assert-True ($repMulti.classifications.INSUFFICIENT_PERMISSION -ge 1) 'Multi-failure distinguished INSUFFICIENT_PERMISSION findings'
    Assert-True ($repMulti.classifications.DEFERRED_REQUIRES_EXECUTION -eq 4) 'Multi-failure still reported all 4 DEFERRED_REQUIRES_EXECUTION checks'

    # --- 5. Real CLI Subprocess Execution of Diagnose-NUKie-PR68.ps1 ---
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $cliOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $diagnosePath -ExpectedLauncherSha256 $approvedLauncherSha -PackageDir $PackageDir 2>&1 | Out-String
    $cliEc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    Assert-True ($cliEc -in @(0, 2, 3)) "Real Diagnose CLI exited cleanly with deterministic code ($cliEc)"
    Assert-True ($cliOut -match '=== DIAGNOSTIC_JSON_BEGIN ===' -and $cliOut -match '=== DIAGNOSTIC_JSON_END ===') 'Real Diagnose CLI emitted delimited JSON block'
    Assert-True ($cliOut -notmatch 'PropertyNotFoundStrict') 'Real Diagnose CLI had zero StrictMode property errors'
    $jsonStart = $cliOut.IndexOf('=== DIAGNOSTIC_JSON_BEGIN ===') + '=== DIAGNOSTIC_JSON_BEGIN ==='.Length
    $jsonEnd   = $cliOut.IndexOf('=== DIAGNOSTIC_JSON_END ===')
    $parsedCliJson = $cliOut.Substring($jsonStart, $jsonEnd - $jsonStart).Trim() | ConvertFrom-Json
    Assert-True ($parsedCliJson.mode -eq 'READ_ONLY_DIAGNOSTIC' -and $parsedCliJson.holdPreserved -eq '#420' -and $parsedCliJson.checks.Count -ge 20) 'Real Diagnose CLI JSON parsed cleanly with all checks'

    # --- 6. Fail-Fast Enforcement Preservation (Reconcile, Verify, Rollback) ---
    function Invoke-NegCli([string]$file, [string[]]$argList, [string]$pat, [string]$desc) {
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $file @argList 2>&1 | Out-String
        $ec = $LASTEXITCODE
        $ErrorActionPreference = $prev
        Assert-True ($ec -ne 0 -and $out -match $pat) "$desc (ec=$ec)"
    }
    Invoke-NegCli $reconcilePath @('-ExpectedLauncherSha256', 'bad-hash', '-DryRun') 'Invalid ExpectedLauncherSha256' 'Fail-fast preserved: Reconcile rejects bad SHA'
    Invoke-NegCli $verifyPath @('-ExpectedLauncherSha256', $approvedLauncherSha, '-RunS4uDrill') 'explicit separate authorization' 'Fail-fast preserved: Verify rejects unauthorized S4U drill'

    # Constrained rollback fail-fast preservation
    $rbDir = Join-Path $tmpRoot 'rb_bad'
    New-Item -ItemType Directory -Path $rbDir -Force | Out-Null
    $rbXml = Join-Path $rbDir 'RBLVNT-Disabled-Runner.xml'
    [System.IO.File]::WriteAllText($rbXml, '<Task/>', $utf8NoBom)
    $rbXmlSha = (Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $rbXml -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText((Join-Path $rbDir 'backup-manifest.json'), (@{ launcherPath = 'C:\Temp\evil.cjs'; launcherExistedBefore = $false; taskXmlBackupFile = 'RBLVNT-Disabled-Runner.xml'; taskXmlBackupSha256 = $rbXmlSha } | ConvertTo-Json), $utf8NoBom)
    Assert-Throws { Invoke-ManualBackupRestore -BackupDir $rbDir -SkipAclLock -ApplyTaskXml { param($x) } } 'destination mismatch' 'Fail-fast preserved: Rollback rejects mismatched destination'

    # Fail-closed port check timeout preservation
    $emptyL = { ,([System.Net.IPEndPoint[]]@()) }
    Assert-True ((Test-LoopbackPortClosed -Port 59876 -ConnectTimeoutMs 1 -GetActiveListeners $emptyL) -eq $false) 'Fail-closed preserved: port timeout returns false'
} finally {
    if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Output "PERMANENT_TEST_SUITE_SUMMARY: PASSED=$passed FAILED=$failed"
if ($failed -gt 0) { exit 1 }
exit 0
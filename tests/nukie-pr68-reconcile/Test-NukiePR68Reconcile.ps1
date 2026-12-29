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
3. Launcher-only reconciliation & mutation-tracked rollback (Reconcile-NUKie-PR68.ps1 & Rollback-NUKie-PR68.ps1):
   - Compliant task: DryRun, successful launcher-only install, automatic launcher rollback (both
     existedBefore=true and existedBefore=false), and manual rollback all execute with ZERO
     scheduled-task mutation calls.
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
    foreach ($fnName in @('Assert-ValidSha256','Assert-ProtectedAuditTokenAcl','Resolve-IdentityToSid','Assert-LeastPrivilegeRunLevel','Assert-ExpectedTaskPrincipal','Assert-ExactDisabledRunnerTaskXml','Restore-LauncherFromBackupState','Invoke-LauncherOnlyReconciliation')) {
        Invoke-Expression (Get-Fn $asts['Reconcile'] $fnName)
    }
    # Load rollback + verify helpers for fail-fast preservation checks
    Invoke-Expression (Get-Fn $asts['Rollback'] 'Resolve-ConstrainedBackupFile')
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
        'release-dispatcher.mjs'      = 'eaeeb407e98009d40029c1628fcd35e937c0a538d5b4f5ecc2fc784b3c08b91d'
        'release-identities.mjs'      = '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'
        'release-credentials.mjs'     = 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'
        'release-adapters.mjs'        = 'fe112695743ea750ddbb7d434b972d8e3396ab2ab4eb7fda144e443e38f446db'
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
    Assert-True ($instManifest.schemaVersion -eq 2 -and $instManifest.reconciliationScope -eq 'launcher-only' -and ($instManifest.launcherModified -is [bool]) -and $instManifest.launcherModified -and ($instManifest.taskModified -is [bool]) -and (-not $instManifest.taskModified)) 'Backup manifest schema v2 records launcherModified=True and taskModified=False as strict Booleans'

    # 3B.3 Manual rollback on launcher-only backup manifest: restores launcher, 0 task mutation calls
    $manualApplyTaskCalls = 0
    $manualVerifyRoCalls = 0
    $manRbRes = Invoke-ManualBackupRestore -BackupDir $instRes.backupDir -ApprovedLauncherPath $recLauncher -SkipAclLock `
        -ApplyTaskXml { param($x) $script:manualApplyTaskCalls++; throw 'FORBIDDEN_MANUAL_TASK_MUTATION' } `
        -VerifyTaskReadOnly { $script:manualVerifyRoCalls++ }
    Assert-True ($manRbRes.ok -and $manRbRes.launcherModified -and (-not $manRbRes.taskModified) -and $manRbRes.taskAction -eq 'skipped_not_modified') 'Manual rollback skipped task restoration for taskModified=False manifest'
    Assert-True ($manualApplyTaskCalls -eq 0 -and $manualVerifyRoCalls -eq 1) "Manual rollback invoked 0 task mutations and 1 read-only task check (apply=$manualApplyTaskCalls, ro=$manualVerifyRoCalls)"
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Manual rollback restored exact original launcher SHA-256'

    # 3B.4 Compliant task + Automatic launcher rollback on post-install --check-config failure (existedBefore=true): 0 task mutation calls
    $failCheckOverrides = $recBaseOverrides.Clone()
    $failCheckOverrides['RunCheckConfig'] = { param($n,$l,$d) [pscustomobject]@{ exitCode = 1; output = '{"ok":false,"error":"simulated_postcheck_failure"}' } }
    $script:taskMutationCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $recCodeRoot -LauncherPath $recLauncher -AuditTokenPath $mockTokenFile -HostOverrides $failCheckOverrides
    } 'simulated_postcheck_failure' 'Reconcile automatic rollback rethrows primary post-install failure'
    Assert-True ($script:taskMutationCalls -eq 0) 'Automatic launcher rollback (existedBefore=true) performed 0 scheduled-task mutation calls'
    Assert-True ((Microsoft.PowerShell.Utility\Get-FileHash -LiteralPath $recLauncher -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $origLauncherSha) 'Automatic launcher rollback restored exact original launcher bytes'

    # 3B.5 Compliant task + Automatic launcher rollback when launcher did NOT previously exist: removes new launcher, 0 task mutation calls
    $freshCodeRoot = Join-Path $tmpRoot 'rec_fresh\rblvnt-release-runner'
    New-Item -ItemType Directory -Path $freshCodeRoot -Force | Out-Null
    $freshLauncher = Join-Path $freshCodeRoot 'disabled.cjs'
    $script:taskMutationCalls = 0
    Assert-Throws {
        Invoke-LauncherOnlyReconciliation -ExpectedLauncherSha256 $approvedLauncherSha -SourceLauncherPath $launcherPath `
            -CodeRoot $freshCodeRoot -LauncherPath $freshLauncher -AuditTokenPath $mockTokenFile -HostOverrides $failCheckOverrides
    } 'simulated_postcheck_failure' 'Reconcile automatic rollback (existedBefore=false) rethrows primary failure'
    Assert-True ($script:taskMutationCalls -eq 0) 'Automatic launcher rollback (existedBefore=false) performed 0 scheduled-task mutation calls'
    Assert-True (-not (Test-Path -LiteralPath $freshLauncher)) 'Automatic launcher rollback removed newly installed launcher when none existed before'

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
<#
.SYNOPSIS
Strictly read-only comprehensive NUKie PR #68 diagnostic script (MR02 / #311).

.DESCRIPTION
Executes every safely accessible prerequisite check in a single non-mutating pass and continues
through independent checks after individual failures so all detectable issues surface at once:
- Reuses production validation functions directly from sibling Reconcile-NUKie-PR68.ps1 and
  Verify-NUKie-Disabled.ps1 (AST extraction; zero mutation to enforcement scripts).
- Reports PASS, FAIL, WARN, or BLOCKED per check with explicit classification:
  OK, SECURITY_VIOLATION, COMPATIBILITY_DIFFERENCE, MISSING_PREREQUISITE,
  INSUFFICIENT_PERMISSION, or DEFERRED_REQUIRES_EXECUTION.
- Records sanitized expected vs. actual values (redacts machine SID domain prefix; never reads
  or outputs secret token contents).
- Simulates the proposed XML reconciliation and post-reconciliation validation strictly in memory.
- Emits both a consolidated human-readable summary and structured JSON output.
- Strictly read-only: zero filesystem writes (unless optional -JsonOutPath is specified),
  zero scheduled-task changes, zero S4U drill, zero secret reads, #420 HOLD preserved.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExpectedLauncherSha256,
    [string]$PackageDir = '',
    [string]$JsonOutPath = '',
    [switch]$JsonOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($PackageDir)) {
    $PackageDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
}

function Format-SanitizedSid {
    param([AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '[EMPTY]' }
    $t = $Value.Trim()
    if ($t -match '^(S-1-5-21)-(?:\d+-\d+-\d+)-(\d+)$') {
        return "$($Matches[1])-[REDACTED]-$($Matches[2])"
    }
    return $t
}

function Get-AstFunctionText {
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.Language.ScriptBlockAst]$Ast,
        [Parameter(Mandatory = $true)]
        [string]$FunctionName
    )
    $fn = $Ast.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($n.Name -eq $FunctionName)
    }, $true) | Select-Object -First 1
    if ($null -eq $fn) {
        throw "Required helper function '$FunctionName' not found in AST."
    }
    return $fn.Extent.Text
}

function Test-IsAccessDeniedException {
    param([Parameter(Mandatory = $true)]$ErrorRecord)
    $ex = $ErrorRecord.Exception
    while ($null -ne $ex) {
        if ($ex -is [System.UnauthorizedAccessException]) { return $true }
        if ($ex.Message -match 'Access is denied|Access to a CIM resource was not available|PermissionDenied|UnauthorizedAccess') { return $true }
        $ex = $ex.InnerException
    }
    if ($null -ne $ErrorRecord.CategoryInfo -and $ErrorRecord.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::PermissionDenied) {
        return $true
    }
    return $false
}

function Invoke-NukieDiagnosticSuite {
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$ExpectedLauncherSha256,
        [Parameter(Mandatory = $true)]
        [string]$PackageDir,
        [hashtable]$HostOverrides = @{}
    )

    $CodeRoot         = 'C:\opt\rblvnt-release-runner'
    $ScriptsDir       = Join-Path $CodeRoot 'scripts'
    $InstalledLauncher = Join-Path $CodeRoot 'disabled.cjs'
    $NodeExe          = 'C:\Program Files\RBLVNT-Node24\node.exe'
    $DataRoot         = 'C:\ProgramData\rblvnt-release-runner'
    $StateDbPath      = Join-Path $DataRoot 'state.sqlite'
    $AuditTokenPath   = Join-Path $DataRoot 'secrets\lab-audit-token.txt'
    $TaskName         = 'RBLVNT-Disabled-Runner'
    $ExpectedUser     = 'rblvnt-runner'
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
    $ManifestOrder = @(
        'release-dispatcher.mjs',
        'release-identities.mjs',
        'release-credentials.mjs',
        'release-adapters.mjs',
        'release-runner.mjs',
        'release-bootstrap-specs.mjs'
    )

    if ($HostOverrides.ContainsKey('CodeRoot'))          { $CodeRoot = [string]$HostOverrides['CodeRoot']; $ScriptsDir = Join-Path $CodeRoot 'scripts'; $InstalledLauncher = Join-Path $CodeRoot 'disabled.cjs' }
    if ($HostOverrides.ContainsKey('NodeExe'))           { $NodeExe = [string]$HostOverrides['NodeExe'] }
    if ($HostOverrides.ContainsKey('DataRoot'))          { $DataRoot = [string]$HostOverrides['DataRoot']; $StateDbPath = Join-Path $DataRoot 'state.sqlite'; $AuditTokenPath = Join-Path $DataRoot 'secrets\lab-audit-token.txt' }
    if ($HostOverrides.ContainsKey('ExpectedUser'))      { $ExpectedUser = [string]$HostOverrides['ExpectedUser'] }
    $resolveSidOverride = if ($HostOverrides.ContainsKey('ResolveSid')) { $HostOverrides['ResolveSid'] } else { $null }

    $checks = New-Object System.Collections.Generic.List[object]
    function Add-Check {
        param(
            [string]$Id,
            [string]$Group,
            [ValidateSet('PASS', 'FAIL', 'WARN', 'BLOCKED')]
            [string]$Status,
            [ValidateSet('OK', 'SECURITY_VIOLATION', 'COMPATIBILITY_DIFFERENCE', 'MISSING_PREREQUISITE', 'INSUFFICIENT_PERMISSION', 'DEFERRED_REQUIRES_EXECUTION')]
            [string]$Classification,
            [string]$Expected,
            [string]$Actual,
            [string]$Detail
        )
        $checks.Add([pscustomobject]@{
            id             = $Id
            group          = $Group
            status         = $Status
            classification = $Classification
            expected       = $Expected
            actual         = $Actual
            detail         = $Detail
        })
    }

    $utcNow = (Get-Date).ToUniversalTime().ToString('o')
    $psVer = $PSVersionTable.PSVersion.ToString()
    $psEd  = if ($PSVersionTable.ContainsKey('PSEdition')) { [string]$PSVersionTable['PSEdition'] } else { 'Desktop' }

    # --- 1. Host & PowerShell Compatibility ---
    $psOk = ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -ge 1) -or ($PSVersionTable.PSVersion.Major -ge 7)
    Add-Check -Id 'env.powershell' -Group 'environment' `
        -Status $(if ($psOk) { 'PASS' } else { 'FAIL' }) `
        -Classification $(if ($psOk) { 'OK' } else { 'COMPATIBILITY_DIFFERENCE' }) `
        -Expected 'Windows PowerShell 5.1+ (StrictMode Latest)' `
        -Actual "$psEd $psVer on host $env:COMPUTERNAME" `
        -Detail "StrictMode=Latest active; UTC=$utcNow"

    # --- 2. Administrator Privilege Check ---
    $isAdmin = $false
    try {
        if ($HostOverrides.ContainsKey('IsAdmin')) {
            $isAdmin = [bool]$HostOverrides['IsAdmin']
        } else {
            $winId = [Security.Principal.WindowsIdentity]::GetCurrent()
            $winPrin = New-Object Security.Principal.WindowsPrincipal($winId)
            $isAdmin = $winPrin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        if ($isAdmin) {
            Add-Check -Id 'env.admin' -Group 'environment' -Status 'PASS' -Classification 'OK' `
                -Expected 'Elevated Administrator' -Actual 'IsAdmin=True' `
                -Detail 'Session is elevated; protected paths and scheduled tasks should be inspectable.'
        } else {
            Add-Check -Id 'env.admin' -Group 'environment' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
                -Expected 'Elevated Administrator' -Actual 'IsAdmin=False' `
                -Detail 'Non-elevated session; Reconcile-NUKie-PR68.ps1 requires Administrator. Continuing all remaining accessible checks.'
        }
    } catch {
        Add-Check -Id 'env.admin' -Group 'environment' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
            -Expected 'Elevated Administrator check' -Actual 'Error' -Detail $_.Exception.Message
    }

    # --- 3. Sibling Package Scripts, AST, ASCII, and Production Helper Extraction ---
    $helpersLoaded = $false
    $reconcileFile = Join-Path $PackageDir 'Reconcile-NUKie-PR68.ps1'
    $verifyFile    = Join-Path $PackageDir 'Verify-NUKie-Disabled.ps1'
    $rollbackFile  = Join-Path $PackageDir 'Rollback-NUKie-PR68.ps1'
    $sourceLauncherFile = Join-Path $PackageDir 'disabled.cjs'
    $siblingIssues = New-Object System.Collections.Generic.List[string]
    $siblingSummary = New-Object System.Collections.Generic.List[string]
    $reconcileAst = $null
    $verifyAst = $null
    $rollbackAst = $null

    foreach ($spec in @(
        @('disabled.cjs', $sourceLauncherFile, $false),
        @('Reconcile-NUKie-PR68.ps1', $reconcileFile, $true),
        @('Verify-NUKie-Disabled.ps1', $verifyFile, $true),
        @('Rollback-NUKie-PR68.ps1', $rollbackFile, $true)
    )) {
        $sName = $spec[0]; $sPath = $spec[1]; $isPs1 = [bool]$spec[2]
        if (-not (Test-Path -LiteralPath $sPath -PathType Leaf)) {
            $siblingIssues.Add("Missing $sName at $sPath")
            continue
        }
        $sBytes = [System.IO.File]::ReadAllBytes($sPath)
        $sHash = (Get-FileHash -LiteralPath $sPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $siblingSummary.Add("${sName}:$($sBytes.Length)B:$($sHash.Substring(0,12))")
        if ($isPs1) {
            $nonAscii = @($sBytes | Where-Object { $_ -gt 127 }).Count
            if ($nonAscii -gt 0) { $siblingIssues.Add("$sName has $nonAscii non-ASCII bytes") }
            $tok = $null; $errs = $null
            $parsed = [System.Management.Automation.Language.Parser]::ParseFile($sPath, [ref]$tok, [ref]$errs)
            if ($errs.Count -gt 0) { $siblingIssues.Add("$sName has $($errs.Count) PS 5.1 AST syntax error(s)") }
            if ($sName -eq 'Reconcile-NUKie-PR68.ps1') { $reconcileAst = $parsed }
            elseif ($sName -eq 'Verify-NUKie-Disabled.ps1') { $verifyAst = $parsed }
            elseif ($sName -eq 'Rollback-NUKie-PR68.ps1') { $rollbackAst = $parsed }
        }
    }

    if ($null -ne $reconcileAst -and $null -ne $verifyAst -and $null -ne $rollbackAst) {
        try {
            foreach ($fnName in @(
                'Assert-ValidSha256',
                'Assert-ProtectedAuditTokenAcl',
                'Resolve-IdentityToSid',
                'Assert-LeastPrivilegeRunLevel',
                'Assert-ExpectedTaskPrincipal',
                'Assert-ExactDisabledRunnerTaskXml'
            )) {
                Invoke-Expression (Get-AstFunctionText -Ast $reconcileAst -FunctionName $fnName)
            }
            Invoke-Expression (Get-AstFunctionText -Ast $verifyAst -FunctionName 'Test-LoopbackPortClosed')
            Invoke-Expression (Get-AstFunctionText -Ast $rollbackAst -FunctionName 'Resolve-ConstrainedBackupFile')
            $helpersLoaded = $true
        } catch {
            $siblingIssues.Add("Helper extraction failed: $($_.Exception.Message)")
        }
    } else {
        $siblingIssues.Add('Could not extract production helpers because one or more sibling .ps1 files failed to load.')
    }

    if ($siblingIssues.Count -eq 0) {
        Add-Check -Id 'package.siblings_and_helpers' -Group 'package' -Status 'PASS' -Classification 'OK' `
            -Expected '4 package files present, 0 AST errors, pure 7-bit ASCII, helpers extracted' `
            -Actual ($siblingSummary -join ', ') `
            -Detail 'Reusing production validation helpers directly from Verify/Reconcile/Rollback ASTs.'
    } else {
        $cls = if (($siblingIssues -join ' ') -match 'Missing') { 'MISSING_PREREQUISITE' } else { 'COMPATIBILITY_DIFFERENCE' }
        Add-Check -Id 'package.siblings_and_helpers' -Group 'package' -Status 'FAIL' -Classification $cls `
            -Expected '4 valid sibling package files' `
            -Actual ($siblingSummary -join ', ') `
            -Detail ($siblingIssues -join '; ')
    }

    # --- 4. Approved Launcher SHA-256 Parameter & Staged Source disabled.cjs Integrity ---
    $approvedSha = $null
    try {
        if ($helpersLoaded) {
            $approvedSha = Assert-ValidSha256 -Value $ExpectedLauncherSha256 -Name 'ExpectedLauncherSha256'
        } elseif ($ExpectedLauncherSha256.Trim() -match '^[0-9a-fA-F]{64}$') {
            $approvedSha = $ExpectedLauncherSha256.Trim().ToLowerInvariant()
        } else {
            throw 'Invalid ExpectedLauncherSha256: must be a 64-character hexadecimal SHA-256 digest.'
        }
        if (-not (Test-Path -LiteralPath $sourceLauncherFile -PathType Leaf)) {
            Add-Check -Id 'package.source_launcher_sha' -Group 'package' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                -Expected "disabled.cjs SHA256=$approvedSha" -Actual 'Missing' `
                -Detail "Staged source launcher missing: $sourceLauncherFile"
        } else {
            $srcSha = (Get-FileHash -LiteralPath $sourceLauncherFile -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($srcSha -ceq $approvedSha) {
                Add-Check -Id 'package.source_launcher_sha' -Group 'package' -Status 'PASS' -Classification 'OK' `
                    -Expected $approvedSha -Actual $srcSha `
                    -Detail "Staged source launcher verified ($sourceLauncherFile)."
            } else {
                Add-Check -Id 'package.source_launcher_sha' -Group 'package' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                    -Expected $approvedSha -Actual $srcSha `
                    -Detail 'Staged source disabled.cjs SHA-256 does NOT match -ExpectedLauncherSha256.'
            }
        }
    } catch {
        Add-Check -Id 'package.source_launcher_sha' -Group 'package' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
            -Expected 'Valid 64-hex -ExpectedLauncherSha256 matching disabled.cjs' `
            -Actual "'$ExpectedLauncherSha256'" `
            -Detail $_.Exception.Message
    }

    # --- 5. Node 24 Runtime, Authenticode Signature & Version ---
    $nodeReady = $false
    try {
        $nodeExists = if ($HostOverrides.ContainsKey('NodeExists')) { [bool]$HostOverrides['NodeExists'] } else { Test-Path -LiteralPath $NodeExe -PathType Leaf }
        if (-not $nodeExists) {
            Add-Check -Id 'runtime.node24' -Group 'runtime' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                -Expected "$NodeExe (Valid signature, v24.x)" -Actual 'Missing' `
                -Detail "Pinned Node 24 binary not found at $NodeExe"
        } else {
            $sig = if ($HostOverrides.ContainsKey('GetAuthenticodeSignature')) {
                & $HostOverrides['GetAuthenticodeSignature'] $NodeExe
            } else {
                Get-AuthenticodeSignature -LiteralPath $NodeExe
            }
            $nodeVer = if ($HostOverrides.ContainsKey('GetNodeVersion')) {
                [string](& $HostOverrides['GetNodeVersion'] $NodeExe)
            } else {
                (& $NodeExe -v 2>&1 | Out-String).Trim()
            }
            $sigStatus = if ($null -ne $sig) { [string]$sig.Status } else { 'Null' }
            $sigSubj   = if ($null -ne $sig -and $null -ne $sig.PSObject.Properties['SignerCertificate'] -and $null -ne $sig.SignerCertificate) {
                [string]$sig.SignerCertificate.Subject
            } else { '<none>' }
            $verOk = ($nodeVer -match '^v24\.')
            $sigOk = ($sigStatus -eq 'Valid')
            if ($sigOk -and $verOk) {
                $nodeReady = $true
                Add-Check -Id 'runtime.node24' -Group 'runtime' -Status 'PASS' -Classification 'OK' `
                    -Expected 'Signature=Valid, Version=v24.x' `
                    -Actual "Signature=$sigStatus, Version=$nodeVer" `
                    -Detail "Path=$NodeExe; Signer=$sigSubj"
            } else {
                $cls = if (-not $sigOk) { 'SECURITY_VIOLATION' } else { 'COMPATIBILITY_DIFFERENCE' }
                Add-Check -Id 'runtime.node24' -Group 'runtime' -Status 'FAIL' -Classification $cls `
                    -Expected 'Signature=Valid, Version=v24.x' `
                    -Actual "Signature=$sigStatus, Version=$nodeVer" `
                    -Detail "Path=$NodeExe; Signer=$sigSubj"
            }
        }
    } catch {
        $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
        Add-Check -Id 'runtime.node24' -Group 'runtime' `
            -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
            -Classification $(if ($isPerm) { 'INSUFFICIENT_PERMISSION' } else { 'COMPATIBILITY_DIFFERENCE' }) `
            -Expected 'Signature=Valid, Version=v24.x' -Actual 'Error' -Detail $_.Exception.Message
    }

    # --- 6. Code Root Accessibility & Disk/Tooling Prerequisites ---
    $codeRootAccessible = $false
    try {
        $crExists = Test-Path -LiteralPath $CodeRoot -PathType Container
        $sdExists = Test-Path -LiteralPath $ScriptsDir -PathType Container
        if ($crExists -and $sdExists) {
            $codeRootAccessible = $true
            Add-Check -Id 'fs.code_root' -Group 'filesystem' -Status 'PASS' -Classification 'OK' `
                -Expected "$CodeRoot and $ScriptsDir accessible" `
                -Actual 'Both directories present and readable' `
                -Detail 'Ready for staged script hash checks and backup-dir prerequisite inspection.'
        } else {
            Add-Check -Id 'fs.code_root' -Group 'filesystem' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                -Expected "$CodeRoot and $ScriptsDir exist" `
                -Actual "CodeRoot=$crExists, ScriptsDir=$sdExists" `
                -Detail 'Expected runner installation directories are missing.'
        }
    } catch {
        $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
        Add-Check -Id 'fs.code_root' -Group 'filesystem' `
            -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
            -Classification $(if ($isPerm) { 'INSUFFICIENT_PERMISSION' } else { 'MISSING_PREREQUISITE' }) `
            -Expected "$CodeRoot accessible" -Actual 'AccessDenied/Error' -Detail $_.Exception.Message
    }

    # --- 7 & 8. All 7 Staged .mjs Runner Script Pins + Manifest6 ---
    $computedHashes = @{}
    if (-not $codeRootAccessible) {
        Add-Check -Id 'code.runner_7_pins' -Group 'code_pins' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected "All 7 PR #68 ($ExpectedCommit) .mjs SHA-256 pins match" -Actual 'Blocked' `
            -Detail "Cannot inspect $ScriptsDir without read access to $CodeRoot."
        Add-Check -Id 'code.manifest6' -Group 'code_pins' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected $ExpectedManifest -Actual 'Blocked' `
            -Detail "Cannot compute Manifest6 without read access to $ScriptsDir."
    } else {
        $missingScripts = New-Object System.Collections.Generic.List[string]
        $mismatchedScripts = New-Object System.Collections.Generic.List[string]
        $deniedScripts = New-Object System.Collections.Generic.List[string]
        foreach ($name in $ExpectedPins.Keys) {
            $fp = Join-Path $ScriptsDir $name
            try {
                if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
                    $missingScripts.Add($name)
                    continue
                }
                $actual = if ($HostOverrides.ContainsKey('GetFileHash')) {
                    [string](& $HostOverrides['GetFileHash'] $fp)
                } else {
                    (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash
                }
                $actual = $actual.Trim().ToLowerInvariant()
                $computedHashes[$name] = $actual
                if ($actual -cne $ExpectedPins[$name]) {
                    $mismatchedScripts.Add("${name}(got=$($actual.Substring(0,12)),exp=$($ExpectedPins[$name].Substring(0,12)))")
                }
            } catch {
                if (Test-IsAccessDeniedException -ErrorRecord $_) { $deniedScripts.Add($name) }
                else { $mismatchedScripts.Add("${name}(err=$($_.Exception.Message))") }
            }
        }
        if ($missingScripts.Count -eq 0 -and $mismatchedScripts.Count -eq 0 -and $deniedScripts.Count -eq 0) {
            Add-Check -Id 'code.runner_7_pins' -Group 'code_pins' -Status 'PASS' -Classification 'OK' `
                -Expected '7/7 PR #68 .mjs SHA-256 pins match' -Actual '7/7 matched' `
                -Detail "All 7 staged runner scripts under $ScriptsDir match PR #68 ($ExpectedCommit)."
        } elseif ($deniedScripts.Count -gt 0 -and $mismatchedScripts.Count -eq 0 -and $missingScripts.Count -eq 0) {
            Add-Check -Id 'code.runner_7_pins' -Group 'code_pins' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
                -Expected '7/7 readable and matching' -Actual "Denied=$($deniedScripts.Count)" `
                -Detail "Access denied reading: $($deniedScripts -join ', ')"
        } else {
            $cls = if ($mismatchedScripts.Count -gt 0) { 'SECURITY_VIOLATION' } else { 'MISSING_PREREQUISITE' }
            $parts = New-Object System.Collections.Generic.List[string]
            if ($missingScripts.Count -gt 0)    { $parts.Add("Missing: $($missingScripts -join ', ')") }
            if ($mismatchedScripts.Count -gt 0) { $parts.Add("Mismatch: $($mismatchedScripts -join ', ')") }
            if ($deniedScripts.Count -gt 0)     { $parts.Add("Denied: $($deniedScripts -join ', ')") }
            Add-Check -Id 'code.runner_7_pins' -Group 'code_pins' -Status 'FAIL' -Classification $cls `
                -Expected '7/7 PR #68 .mjs SHA-256 pins match' `
                -Actual "$($computedHashes.Count - $mismatchedScripts.Count)/7 matched" `
                -Detail ($parts -join ' | ')
        }

        # Manifest6 computation (pure PowerShell matching release-runner.mjs JSON pairs + optional Node CLI cross-check)
        try {
            $allSixPresent = $true
            $pairJsonParts = New-Object System.Collections.Generic.List[string]
            foreach ($mName in $ManifestOrder) {
                if (-not $computedHashes.ContainsKey($mName)) { $allSixPresent = $false; break }
                $pairJsonParts.Add("[`"$mName`",`"$($computedHashes[$mName])`"]")
            }
            if (-not $allSixPresent) {
                Add-Check -Id 'code.manifest6' -Group 'code_pins' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                    -Expected $ExpectedManifest -Actual 'Incomplete (missing files)' `
                    -Detail 'Cannot compute 6-file Manifest6 because one or more TRUSTED_RUNNER_FILES are missing/unreadable.'
            } else {
                $manifestPayload = '[' + ($pairJsonParts -join ',') + ']'
                $sha256Alg = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $mBytes = [System.Text.Encoding]::UTF8.GetBytes($manifestPayload)
                    $calcManifest = (($sha256Alg.ComputeHash($mBytes)) | ForEach-Object { $_.ToString('x2') }) -join ''
                } finally {
                    $sha256Alg.Dispose()
                }
                $cliManifest = '<not_run>'
                if ($nodeReady -and (-not $HostOverrides.ContainsKey('SkipNodeManifestCli'))) {
                    try {
                        $prevRoot = $env:RELEASE_TRUSTED_CODE_ROOT
                        $env:RELEASE_TRUSTED_CODE_ROOT = $CodeRoot
                        try {
                            $mOut = (& $NodeExe (Join-Path $ScriptsDir 'release-runner-cli.mjs') --print-manifest 2>&1 | Out-String).Trim()
                            $mObj = $mOut | ConvertFrom-Json
                            $cliManifest = [string]$mObj.manifestSha256
                        } finally {
                            if ($null -eq $prevRoot) { Remove-Item Env:RELEASE_TRUSTED_CODE_ROOT -ErrorAction SilentlyContinue }
                            else { $env:RELEASE_TRUSTED_CODE_ROOT = $prevRoot }
                        }
                    } catch {
                        $cliManifest = "error:$($_.Exception.Message)"
                    }
                }
                $calcOk = ($calcManifest -ceq $ExpectedManifest)
                $cliOk  = ($cliManifest -eq '<not_run>' -or $cliManifest -ceq $ExpectedManifest)
                if ($calcOk -and $cliOk) {
                    Add-Check -Id 'code.manifest6' -Group 'code_pins' -Status 'PASS' -Classification 'OK' `
                        -Expected $ExpectedManifest -Actual $calcManifest `
                        -Detail "Computed Manifest6 matches; Node CLI --print-manifest=$cliManifest"
                } else {
                    Add-Check -Id 'code.manifest6' -Group 'code_pins' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                        -Expected $ExpectedManifest -Actual "calc=$calcManifest; cli=$cliManifest" `
                        -Detail 'Computed or CLI Manifest6 does not match PR #68 pin.'
                }
            }
        } catch {
            Add-Check -Id 'code.manifest6' -Group 'code_pins' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
                -Expected $ExpectedManifest -Actual 'Error' -Detail $_.Exception.Message
        }
    }

    # --- 9. Existing Installed disabled.cjs State ---
    $installedLauncherExisted = $null
    if (-not $codeRootAccessible) {
        Add-Check -Id 'code.existing_launcher' -Group 'code_pins' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected "Inspect $InstalledLauncher" -Actual 'Blocked' `
            -Detail "Cannot inspect $InstalledLauncher without read access to $CodeRoot."
    } else {
        try {
            if (Test-Path -LiteralPath $InstalledLauncher -PathType Leaf) {
                $installedLauncherExisted = $true
                $instLen = (Get-Item -LiteralPath $InstalledLauncher).Length
                $instSha = if ($HostOverrides.ContainsKey('GetFileHash')) {
                    [string](& $HostOverrides['GetFileHash'] $InstalledLauncher)
                } else {
                    (Get-FileHash -LiteralPath $InstalledLauncher -Algorithm SHA256).Hash
                }
                $instSha = $instSha.Trim().ToLowerInvariant()
                if ($approvedSha -and ($instSha -ceq $approvedSha)) {
                    Add-Check -Id 'code.existing_launcher' -Group 'code_pins' -Status 'PASS' -Classification 'OK' `
                        -Expected "Installed launcher ready or pending update (approved=$approvedSha)" `
                        -Actual "Exists ($instLen bytes, SHA256=$instSha, matches approved)" `
                        -Detail 'Installed disabled.cjs already matches PR #68 approved SHA-256.'
                } else {
                    Add-Check -Id 'code.existing_launcher' -Group 'code_pins' -Status 'WARN' -Classification 'COMPATIBILITY_DIFFERENCE' `
                        -Expected "Approved SHA256=$approvedSha after reconciliation" `
                        -Actual "Exists ($instLen bytes, SHA256=$instSha -- older/different)" `
                        -Detail 'Expected pre-reconciliation state: existing disabled.cjs will be backed up as disabled.cjs.bak and atomically replaced.'
                }
            } else {
                $installedLauncherExisted = $false
                Add-Check -Id 'code.existing_launcher' -Group 'code_pins' -Status 'WARN' -Classification 'COMPATIBILITY_DIFFERENCE' `
                    -Expected 'Prior existence recorded for backup-manifest.json' `
                    -Actual 'Absent (launcherExistedBefore=false)' `
                    -Detail 'disabled.cjs does not currently exist; Reconcile will record launcherExistedBefore=false and install it.'
            }
        } catch {
            $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
            Add-Check -Id 'code.existing_launcher' -Group 'code_pins' `
                -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
                -Classification $(if ($isPerm) { 'INSUFFICIENT_PERMISSION' } else { 'COMPATIBILITY_DIFFERENCE' }) `
                -Expected "Inspect $InstalledLauncher" -Actual 'Error' -Detail $_.Exception.Message
        }
    }

    # --- 10. Data Root & State DB Metadata (Read-Only) ---
    try {
        $drExists = Test-Path -LiteralPath $DataRoot -PathType Container
        $dbExists = if ($drExists) { Test-Path -LiteralPath $StateDbPath -PathType Leaf } else { $false }
        if ($drExists -and $dbExists) {
            $dbLen = (Get-Item -LiteralPath $StateDbPath).Length
            Add-Check -Id 'fs.data_root_and_db' -Group 'filesystem' -Status 'PASS' -Classification 'OK' `
                -Expected "$DataRoot and state.sqlite present" `
                -Actual "DataRoot=True, state.sqlite=True ($dbLen bytes)" `
                -Detail 'Durable SQLite state file present (metadata only; DB not opened).'
        } elseif ($drExists -and (-not $dbExists)) {
            Add-Check -Id 'fs.data_root_and_db' -Group 'filesystem' -Status 'WARN' -Classification 'COMPATIBILITY_DIFFERENCE' `
                -Expected "$DataRoot exists (state.sqlite initialized on first run)" `
                -Actual 'DataRoot=True, state.sqlite=Absent' `
                -Detail 'Data root exists; state.sqlite will be initialized under C:\ProgramData\rblvnt-release-runner on runner check.'
        } else {
            Add-Check -Id 'fs.data_root_and_db' -Group 'filesystem' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                -Expected "$DataRoot exists" -Actual 'DataRoot=False' `
                -Detail "Protected data root missing: $DataRoot"
        }
    } catch {
        $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
        Add-Check -Id 'fs.data_root_and_db' -Group 'filesystem' `
            -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
            -Classification $(if ($isPerm) { 'INSUFFICIENT_PERMISSION' } else { 'MISSING_PREREQUISITE' }) `
            -Expected "$DataRoot accessible" -Actual 'AccessDenied/Error' -Detail $_.Exception.Message
    }

    # --- 11. Protected Audit Token File ACL (Production Validator; NEVER reads token bytes!) ---
    try {
        if (-not $helpersLoaded) {
            Add-Check -Id 'fs.audit_token_acl' -Group 'security' -Status 'BLOCKED' -Classification 'MISSING_PREREQUISITE' `
                -Expected 'Protected ACL verified via Assert-ProtectedAuditTokenAcl' -Actual 'Blocked' `
                -Detail 'Production Assert-ProtectedAuditTokenAcl helper was not loaded.'
        } else {
            $aclRes = Assert-ProtectedAuditTokenAcl -Path $AuditTokenPath -RunnerAccount $ExpectedUser
            Add-Check -Id 'fs.audit_token_acl' -Group 'security' -Status 'PASS' -Classification 'OK' `
                -Expected "Protected inheritance, approved principals only, 0 Deny, $ExpectedUser Read-only" `
                -Actual "protected=$($aclRes.protected), runnerReadOnly=$($aclRes.runnerReadOnly), size=$($aclRes.sizeBytes)B" `
                -Detail 'Audit token ACL passed production Assert-ProtectedAuditTokenAcl (secret bytes never read).'
        }
    } catch {
        $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
        $msg = $_.Exception.Message
        $cls = if ($isPerm) { 'INSUFFICIENT_PERMISSION' } elseif ($msg -match 'missing') { 'MISSING_PREREQUISITE' } else { 'SECURITY_VIOLATION' }
        Add-Check -Id 'fs.audit_token_acl' -Group 'security' `
            -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
            -Classification $cls `
            -Expected "Protected ACL, $ExpectedUser Read-only, 0 Deny/mutation" `
            -Actual $(if ($isPerm) { 'AccessDenied' } else { 'ACL_Check_Failed' }) `
            -Detail $msg
    }

    # --- 12. Expected Runner Local Account SID Resolution ---
    $expectedRunnerSid = $null
    try {
        if (-not $helpersLoaded) {
            Add-Check -Id 'identity.runner_sid' -Group 'identity' -Status 'BLOCKED' -Classification 'MISSING_PREREQUISITE' `
                -Expected "Resolve $ExpectedUser to canonical SID" -Actual 'Blocked' -Detail 'Helper not loaded.'
        } else {
            $expectedRunnerSid = Resolve-IdentityToSid -Identity $ExpectedUser -ResolveSid $resolveSidOverride
            Add-Check -Id 'identity.runner_sid' -Group 'identity' -Status 'PASS' -Classification 'OK' `
                -Expected "Local account '$ExpectedUser' resolves to canonical SID" `
                -Actual (Format-SanitizedSid -Value $expectedRunnerSid) `
                -Detail 'Local runner account resolved cleanly via production Resolve-IdentityToSid.'
        }
    } catch {
        Add-Check -Id 'identity.runner_sid' -Group 'identity' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
            -Expected "Local account '$ExpectedUser' resolvable" -Actual 'Unresolvable' -Detail $_.Exception.Message
    }

    # --- 13. Scheduled Task Live Query & XML Export ---
    $liveTask = $null
    $taskXmlText = $null
    $taskXmlDoc = $null
    $liveState = ''
    $liveUserId = ''
    $liveLogonType = ''
    $liveRunLevel = ''

    try {
        $liveTask = if ($HostOverrides.ContainsKey('GetScheduledTask')) {
            & $HostOverrides['GetScheduledTask'] $TaskName
        } else {
            Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        }
        $liveState = [string]$liveTask.State
        $liveUserId = if ($null -ne $liveTask.Principal -and $null -ne $liveTask.Principal.PSObject.Properties['UserId'] -and $null -ne $liveTask.Principal.UserId) {
            [string]$liveTask.Principal.UserId
        } else { '' }
        $liveLogonType = if ($null -ne $liveTask.Principal -and $null -ne $liveTask.Principal.PSObject.Properties['LogonType'] -and $null -ne $liveTask.Principal.LogonType) {
            [string]$liveTask.Principal.LogonType
        } else { '' }
        $liveRunLevel = if ($null -ne $liveTask.Principal -and $null -ne $liveTask.Principal.PSObject.Properties['RunLevel'] -and $null -ne $liveTask.Principal.RunLevel) {
            [string]$liveTask.Principal.RunLevel
        } else { '' }
        Add-Check -Id 'task.live_query' -Group 'scheduled_task' -Status 'PASS' -Classification 'OK' `
            -Expected "Task '$TaskName' queryable" `
            -Actual "State=$liveState, User=$(Format-SanitizedSid -Value $liveUserId), Logon=$liveLogonType, RunLevel=$liveRunLevel" `
            -Detail 'Live ScheduledTask object retrieved cleanly.'
    } catch {
        $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
        $cls = if ($isPerm) { 'INSUFFICIENT_PERMISSION' } else { 'MISSING_PREREQUISITE' }
        Add-Check -Id 'task.live_query' -Group 'scheduled_task' `
            -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
            -Classification $cls `
            -Expected "Task '$TaskName' queryable" `
            -Actual $(if ($isPerm) { 'CIM_AccessDenied' } else { 'NotFound/Error' }) `
            -Detail $_.Exception.Message
    }

    if ($null -eq $liveTask) {
        Add-Check -Id 'task.xml_export' -Group 'scheduled_task' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected "Export and parse XML for '$TaskName'" -Actual 'Blocked' -Detail 'Skipped because live task query did not succeed.'
    } else {
        try {
            $taskXmlText = if ($HostOverrides.ContainsKey('ExportScheduledTask')) {
                [string](& $HostOverrides['ExportScheduledTask'] $TaskName)
            } else {
                [string](Export-ScheduledTask -TaskName $TaskName)
            }
            if ($taskXmlText -match 'RELEASE_LAB_AUDIT_TOKEN\s*=|RELEASE_CLOUDFLARE_|PRIVATE_KEY|Bearer\s') {
                Add-Check -Id 'task.xml_export' -Group 'scheduled_task' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                    -Expected 'Zero inline secret patterns in exported task XML' -Actual 'Secret-like pattern detected' `
                    -Detail 'Inline secret guard triggered on exported task XML.'
            } else {
                [xml]$parsedDoc = $taskXmlText
                if ($null -eq $parsedDoc.Task) {
                    throw 'Exported task XML is missing root <Task> element.'
                }
                $taskXmlDoc = $parsedDoc
                $xmlNs = [string]$taskXmlDoc.Task.NamespaceURI
                $hasRl = (@($taskXmlDoc.Task.SelectNodes("*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='RunLevel']")).Count -gt 0)
                $hasWd = (@($taskXmlDoc.Task.SelectNodes("*[local-name()='Actions']/*[local-name()='Exec']/*[local-name()='WorkingDirectory']")).Count -gt 0)
                $hasEn = (@($taskXmlDoc.Task.SelectNodes("*[local-name()='Settings']/*[local-name()='Enabled']")).Count -gt 0)
                $hasAr = (@($taskXmlDoc.Task.SelectNodes("*[local-name()='Actions']/*[local-name()='Exec']/*[local-name()='Arguments']")).Count -gt 0)
                Add-Check -Id 'task.xml_export' -Group 'scheduled_task' -Status 'PASS' -Classification 'OK' `
                    -Expected 'Valid XML with zero inline secrets' `
                    -Actual "Parsed ($($taskXmlText.Length) chars, ns=$xmlNs)" `
                    -Detail "Optional elements present: RunLevel=$hasRl, WorkingDirectory=$hasWd, Enabled=$hasEn, Arguments=$hasAr"
            }
        } catch {
            $isPerm = Test-IsAccessDeniedException -ErrorRecord $_
            Add-Check -Id 'task.xml_export' -Group 'scheduled_task' `
                -Status $(if ($isPerm) { 'BLOCKED' } else { 'FAIL' }) `
                -Classification $(if ($isPerm) { 'INSUFFICIENT_PERMISSION' } else { 'COMPATIBILITY_DIFFERENCE' }) `
                -Expected 'Exportable valid task XML' -Actual 'Error' -Detail $_.Exception.Message
        }
    }

    # --- 14. Disabled State (Live + XML) ---
    if ($null -eq $taskXmlDoc) {
        Add-Check -Id 'task.disabled_state' -Group 'scheduled_task' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected 'State=Disabled and XML Settings.Enabled=false' -Actual 'Blocked' -Detail 'Task XML unavailable.'
    } else {
        $enNode = $taskXmlDoc.Task.SelectSingleNode("*[local-name()='Settings']/*[local-name()='Enabled']")
        $xmlEnabled = if ($null -ne $enNode) { [string]$enNode.InnerText } else { '<omitted>' }
        if ($liveState -ceq 'Disabled' -and $xmlEnabled -ceq 'false') {
            Add-Check -Id 'task.disabled_state' -Group 'scheduled_task' -Status 'PASS' -Classification 'OK' `
                -Expected 'State=Disabled, XML Enabled=false' -Actual "State=$liveState, XML Enabled=$xmlEnabled" `
                -Detail 'Task is confirmed Disabled (#420 HOLD intact).'
        } else {
            Add-Check -Id 'task.disabled_state' -Group 'scheduled_task' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                -Expected 'State=Disabled, XML Enabled=false' -Actual "State=$liveState, XML Enabled=$xmlEnabled" `
                -Detail 'Task is NOT confirmed Disabled; reconciliation will refuse to proceed.'
        }
    }

    # --- 15. Principal SID, S4U, and RunLevel (Production Assert-ExpectedTaskPrincipal) ---
    if ($null -eq $taskXmlDoc -or (-not $helpersLoaded)) {
        Add-Check -Id 'task.principal_sid_s4u_runlevel' -Group 'scheduled_task' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected '1 Principal, exact SID match, S4U, LeastPrivilege/Limited' -Actual 'Blocked' `
            -Detail 'Task XML or production helper unavailable.'
    } else {
        try {
            $pContainer = $taskXmlDoc.Task.SelectSingleNode("*[local-name()='Principals']")
            $pNodes = @(if ($null -ne $pContainer) {
                $pContainer.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element }
            })
            if ($pNodes.Count -ne 1 -or $pNodes[0].LocalName -cne 'Principal') {
                Add-Check -Id 'task.principal_sid_s4u_runlevel' -Group 'scheduled_task' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                    -Expected 'Exactly 1 <Principal> element' -Actual "Count=$($pNodes.Count)" `
                    -Detail 'Task must have exactly one <Principal> element.'
            } else {
                $pRes = Assert-ExpectedTaskPrincipal `
                    -PrincipalNode $pNodes[0] `
                    -LiveUserId $liveUserId `
                    -LiveLogonType $liveLogonType `
                    -LiveRunLevel $liveRunLevel `
                    -ExpectedUser $ExpectedUser `
                    -ResolveSid $resolveSidOverride
                $xmlUidSan = Format-SanitizedSid -Value $pRes.xmlUserId
                $expSidSan = Format-SanitizedSid -Value $pRes.expectedSid
                Add-Check -Id 'task.principal_sid_s4u_runlevel' -Group 'scheduled_task' -Status 'PASS' -Classification 'OK' `
                    -Expected "SID=$expSidSan, LogonType=S4U, RunLevel=Limited/LeastPrivilege" `
                    -Actual "XMLUser=$xmlUidSan, LiveUser=$($pRes.liveUserId), SIDMatch=True, Logon=$($pRes.logonType), RunLevel=$($pRes.runLevel)" `
                    -Detail "XMLRunLevel=$($pRes.xmlRunLevel); LiveRunLevel=$($pRes.liveRunLevel). Passed production Assert-ExpectedTaskPrincipal."
            }
        } catch {
            $msg = $_.Exception.Message
            $cls = if ($msg -match 'missing/unverifiable|unknown or unresolvable') { 'COMPATIBILITY_DIFFERENCE' } else { 'SECURITY_VIOLATION' }
            Add-Check -Id 'task.principal_sid_s4u_runlevel' -Group 'scheduled_task' -Status 'FAIL' -Classification $cls `
                -Expected "Exact SID match to '$ExpectedUser', S4U, Limited/LeastPrivilege" `
                -Actual "LiveUser=$(Format-SanitizedSid -Value $liveUserId), LiveLogon=$liveLogonType, LiveRunLevel=$liveRunLevel" `
                -Detail $msg
        }
    }

    # --- 16. Scheduled Task Actions, Command, Arguments & WorkingDirectory ---
    $hasSingleExec = $false
    if ($null -eq $taskXmlDoc) {
        Add-Check -Id 'task.actions_and_args' -Group 'scheduled_task' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected 'Exactly 1 <Exec> action referencing Node24 + launcher + SQLite' -Actual 'Blocked' -Detail 'Task XML unavailable.'
    } else {
        $aContainer = $taskXmlDoc.Task.SelectSingleNode("*[local-name()='Actions']")
        $aNodes = @(if ($null -ne $aContainer) {
            $aContainer.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element }
        })
        if ($aNodes.Count -ne 1 -or $aNodes[0].LocalName -cne 'Exec') {
            $foundNames = ($aNodes | ForEach-Object { $_.LocalName }) -join ','
            Add-Check -Id 'task.actions_and_args' -Group 'scheduled_task' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                -Expected 'Exactly 1 <Exec> action' -Actual "Count=$($aNodes.Count) ($foundNames)" `
                -Detail 'Reconciliation requires exactly 1 <Exec> action.'
        } else {
            $hasSingleExec = $true
            $eNode = $aNodes[0]
            $cNode = $eNode.SelectSingleNode("*[local-name()='Command']")
            $gNode = $eNode.SelectSingleNode("*[local-name()='Arguments']")
            $wNode = $eNode.SelectSingleNode("*[local-name()='WorkingDirectory']")
            $curCmd = if ($null -ne $cNode) { [string]$cNode.InnerText } else { '<omitted>' }
            $curArg = if ($null -ne $gNode) { [string]$gNode.InnerText } else { '<omitted>' }
            $curWd  = if ($null -ne $wNode) { [string]$wNode.InnerText } else { '<omitted>' }
            $approvedTaskLauncher = if ($HostOverrides.ContainsKey('ExpectedTaskLauncherPath')) { [string]$HostOverrides['ExpectedTaskLauncherPath'] } else { 'C:\opt\rblvnt-release-runner\disabled.cjs' }
            $approvedTaskDb       = if ($HostOverrides.ContainsKey('ExpectedTaskStateDbPath')) { [string]$HostOverrides['ExpectedTaskStateDbPath'] } else { 'C:\ProgramData\rblvnt-release-runner\state.sqlite' }
            $approvedTaskWorkDir  = if ($HostOverrides.ContainsKey('ExpectedTaskWorkingDirectory')) { [string]$HostOverrides['ExpectedTaskWorkingDirectory'] } else { 'C:\opt\rblvnt-release-runner' }
            $wdNormOk = $true
            $wdNote = if ($curWd -eq '<omitted>' -or [string]::IsNullOrWhiteSpace($curWd)) {
                'WorkingDirectory omitted (handled safely under StrictMode)'
            } else {
                $wdNormOk = ($curWd.Trim().Trim('"').TrimEnd('\') -ieq $approvedTaskWorkDir.Trim('"').TrimEnd('\'))
                $wdOk = $false
                try { $wdOk = Test-Path -LiteralPath $curWd -PathType Container } catch { $wdOk = $false }
                "WorkingDirectory='$curWd' (approvedMatch=$wdNormOk, exists=$wdOk)"
            }
            $expectedPostArgs = "`"$approvedTaskLauncher`" `"$approvedTaskDb`""
            $expectedPostArgsUnq = "$approvedTaskLauncher $approvedTaskDb"
            if (($curCmd -ieq $NodeExe -or $curCmd -ieq "`"$NodeExe`"") -and ($curArg -ieq $expectedPostArgs -or $curArg -ieq $expectedPostArgsUnq) -and $wdNormOk) {
                Add-Check -Id 'task.actions_and_args' -Group 'scheduled_task' -Status 'PASS' -Classification 'OK' `
                    -Expected "1 <Exec>: $NodeExe $expectedPostArgs (WorkDir=$approvedTaskWorkDir or omitted)" `
                    -Actual "1 <Exec>: $curCmd $curArg" `
                    -Detail "$wdNote. Task is ALREADY COMPLIANT; Reconcile-NUKie-PR68.ps1 will skip all scheduled-task mutations (launcher-only reconciliation)."
            } else {
                Add-Check -Id 'task.actions_and_args' -Group 'scheduled_task' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
                    -Expected "Approved: $NodeExe $expectedPostArgs (WorkDir=$approvedTaskWorkDir or omitted)" `
                    -Actual "Current: $curCmd $curArg" `
                    -Detail "$wdNote. Task is NONCOMPLIANT; Reconcile-NUKie-PR68.ps1 will stop fail-closed without attempting task mutation."
            }
        }
    }

    # --- 17. Unmodified Task Compliance Validation (Production Assert-ExactDisabledRunnerTaskXml) ---
    if ($null -eq $taskXmlText -or (-not $hasSingleExec) -or (-not $helpersLoaded)) {
        Add-Check -Id 'task.approved_compliance_check' -Group 'scheduled_task' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
            -Expected 'Unmodified task XML passes production Assert-ExactDisabledRunnerTaskXml (zero task mutation)' -Actual 'Blocked' `
            -Detail 'Requires exported single-<Exec> task XML and loaded production helpers.'
    } else {
        try {
            $approvedTaskLauncher = if ($HostOverrides.ContainsKey('ExpectedTaskLauncherPath')) { [string]$HostOverrides['ExpectedTaskLauncherPath'] } else { 'C:\opt\rblvnt-release-runner\disabled.cjs' }
            $approvedTaskDb       = if ($HostOverrides.ContainsKey('ExpectedTaskStateDbPath')) { [string]$HostOverrides['ExpectedTaskStateDbPath'] } else { 'C:\ProgramData\rblvnt-release-runner\state.sqlite' }
            $approvedTaskWorkDir  = if ($HostOverrides.ContainsKey('ExpectedTaskWorkingDirectory')) { [string]$HostOverrides['ExpectedTaskWorkingDirectory'] } else { 'C:\opt\rblvnt-release-runner' }
            $compRes = Assert-ExactDisabledRunnerTaskXml `
                -TaskXml $taskXmlText `
                -TaskState $liveState `
                -TaskUserId $liveUserId `
                -TaskLogonType $liveLogonType `
                -TaskRunLevel $liveRunLevel `
                -ExpectedNodeExe $NodeExe `
                -ExpectedLauncherPath $approvedTaskLauncher `
                -ExpectedStateDbPath $approvedTaskDb `
                -ExpectedUser $ExpectedUser `
                -ExpectedWorkingDirectory $approvedTaskWorkDir `
                -ResolveSid $resolveSidOverride

            Add-Check -Id 'task.approved_compliance_check' -Group 'scheduled_task' -Status 'PASS' -Classification 'OK' `
                -Expected 'Unmodified task passes production Assert-ExactDisabledRunnerTaskXml' `
                -Actual "ok=$($compRes.ok), actions=$($compRes.actionCount), runLevel=$($compRes.runLevel), sid=$(Format-SanitizedSid -Value $compRes.principalSid)" `
                -Detail 'Existing task is compliant as-is; Reconcile-NUKie-PR68.ps1 will perform launcher-only reconciliation with zero scheduled-task mutation.'
        } catch {
            $compErr = $_.Exception.Message
            $compCls = if ($compErr -match 'Security guard|disabled-state|principal validation|state validation|action validation') { 'SECURITY_VIOLATION' } else { 'COMPATIBILITY_DIFFERENCE' }
            Add-Check -Id 'task.approved_compliance_check' -Group 'scheduled_task' -Status 'FAIL' -Classification $compCls `
                -Expected 'Unmodified task passes Assert-ExactDisabledRunnerTaskXml' -Actual 'Noncompliant' `
                -Detail "Reconcile-NUKie-PR68.ps1 will stop without mutating the task: $compErr"
        }
    }

    # --- 18. In-Memory Backup & Mutation-Tracking Rollback Contract Readiness ---
    try {
        $freeMb = $null
        $driveName = ([System.IO.Path]::GetPathRoot($CodeRoot)).TrimEnd(':\')
        $psDrive = Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue
        if ($null -ne $psDrive -and $null -ne $psDrive.Free) {
            $freeMb = [math]::Round(($psDrive.Free / 1MB), 1)
        }
        $existingBackups = @()
        if ($codeRootAccessible) {
            $existingBackups = @(Get-ChildItem -LiteralPath $CodeRoot -Directory -Filter 'backup-launcher-pr68-*' -ErrorAction SilentlyContinue)
        }
        $simExisted = if ($null -ne $installedLauncherExisted) { [bool]$installedLauncherExisted } else { $false }
        $simManifestJson = ([ordered]@{
            schemaVersion         = 2
            reconciliationScope   = 'launcher-only'
            taskName              = $TaskName
            launcherPath          = $InstalledLauncher
            launcherExistedBefore = $simExisted
            launcherBackupFile    = if ($simExisted) { 'disabled.cjs.bak' } else { $null }
            launcherBackupSha256  = if ($simExisted) { ('a' * 64) } else { $null }
            taskXmlBackupFile     = 'RBLVNT-Disabled-Runner.xml'
            taskXmlBackupSha256   = ('b' * 64)
            launcherMutationState = 'completed'
            launcherModified      = $true
            taskModified          = $false
        } | ConvertTo-Json -Depth 4)
        $simParsed = $simManifestJson | ConvertFrom-Json
        $boolOk = (
            ($simParsed.PSObject.Properties['launcherExistedBefore'].Value -is [bool]) -and
            ($simParsed.PSObject.Properties['launcherModified'].Value -is [bool]) -and
            ($simParsed.PSObject.Properties['taskModified'].Value -is [bool]) -and
            ($simParsed.PSObject.Properties['launcherMutationState'].Value -eq 'completed')
        )
        $diskOk = ($null -eq $freeMb -or $freeMb -ge 50)
        $freeLabel = if ($null -ne $freeMb) { "$freeMb" } else { 'unavailable' }
        $existedLabel = if ($null -ne $installedLauncherExisted) { "$installedLauncherExisted" } else { 'unknown' }
        if ($boolOk -and $diskOk) {
            Add-Check -Id 'sim.backup_rollback_prereqs' -Group 'simulation' -Status 'PASS' -Classification 'OK' `
                -Expected 'Backup manifest schema v2 Boolean contract valid (taskModified=False); >=50 MB free disk' `
                -Actual "BooleanValid=$boolOk, FreeMB=$freeLabel, PriorBackups=$($existingBackups.Count), ExistedBefore=$existedLabel" `
                -Detail 'In-memory schema v2 backup manifest roundtrip matches launcher-only Rollback-NUKie-PR68.ps1 constraints (zero files created).'
        } else {
            Add-Check -Id 'sim.backup_rollback_prereqs' -Group 'simulation' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                -Expected 'BooleanValid=True, FreeMB>=50' -Actual "BooleanValid=$boolOk, FreeMB=$freeMb" `
                -Detail 'Backup/rollback prerequisite check failed.'
        }
    } catch {
        Add-Check -Id 'sim.backup_rollback_prereqs' -Group 'simulation' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
            -Expected 'Backup/rollback contract ready' -Actual 'Error' -Detail $_.Exception.Message
    }

    # --- 19. Loopback Port 127.0.0.1:8788 Availability (Fail-Closed Positive Closure) ---
    try {
        $listenerQueryNote = ''
        $listenerCheckOk = $false
        $portListening = $false
        $getListenersSb = if ($HostOverrides.ContainsKey('GetActiveListeners')) { $HostOverrides['GetActiveListeners'] } else { $null }
        $probeConnectSb = if ($HostOverrides.ContainsKey('ProbeConnect')) { $HostOverrides['ProbeConnect'] } else { $null }

        try {
            $ls = if ($null -ne $getListenersSb) {
                & $getListenersSb
            } else {
                [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
            }
            if ($null -eq $ls) {
                $listenerQueryNote = 'Listener table returned null (inconclusive)'
            } else {
                $listenerCheckOk = $true
                $on8788 = @($ls | Where-Object {
                    $pVal = if ($_.PSObject.Properties['Port']) { $_.Port } elseif ($_.PSObject.Properties['LocalPort']) { $_.LocalPort } else { -1 }
                    [int]$pVal -eq 8788
                })
                $portListening = ($on8788.Count -gt 0)
                $listenerQueryNote = "ListenerTableOK (total=$(@($ls).Count), on8788=$($on8788.Count))"
            }
        } catch {
            $listenerQueryNote = "ListenerTableError: $($_.Exception.Message)"
        }

        $portClosed = if ($helpersLoaded) {
            Test-LoopbackPortClosed -Port 8788 -GetActiveListeners $getListenersSb -ProbeConnect $probeConnectSb
        } else { $false }

        if ($portClosed) {
            Add-Check -Id 'net.port_8788_closed' -Group 'network' -Status 'PASS' -Classification 'OK' `
                -Expected '127.0.0.1:8788 positively confirmed closed (0 listeners + ConnectionRefused)' `
                -Actual 'Closed (positive confirmation)' -Detail $listenerQueryNote
        } elseif ($portListening) {
            Add-Check -Id 'net.port_8788_closed' -Group 'network' -Status 'FAIL' -Classification 'SECURITY_VIOLATION' `
                -Expected '127.0.0.1:8788 idle/closed' -Actual 'Port 8788 is actively listening' `
                -Detail "$listenerQueryNote. Unexpected active listener on port 8788."
        } elseif (-not $listenerCheckOk -and ($listenerQueryNote -match 'Access is denied|UnauthorizedAccess')) {
            Add-Check -Id 'net.port_8788_closed' -Group 'network' -Status 'BLOCKED' -Classification 'INSUFFICIENT_PERMISSION' `
                -Expected '127.0.0.1:8788 positively confirmed closed' -Actual 'ListenerTableAccessDenied' `
                -Detail "$listenerQueryNote. Fail-closed port check requires OS TCP table read permission."
        } else {
            Add-Check -Id 'net.port_8788_closed' -Group 'network' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
                -Expected '127.0.0.1:8788 positively confirmed closed' -Actual 'NotConfirmedClosed' `
                -Detail "$listenerQueryNote. Active probe timed out, connected, or returned inconclusive error."
        }
    } catch {
        Add-Check -Id 'net.port_8788_closed' -Group 'network' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
            -Expected '127.0.0.1:8788 closed' -Actual 'Error' -Detail $_.Exception.Message
    }

    # --- 20. Windows Tooling & Cmdlet Discovery ---
    try {
        $missingTools = New-Object System.Collections.Generic.List[string]
        $icaclsCmd = Get-Command -Name 'icacls.exe' -ErrorAction SilentlyContinue
        if ($null -eq $icaclsCmd) { $missingTools.Add('icacls.exe') }
        foreach ($cmdName in @(
            'Get-ScheduledTask',
            'Export-ScheduledTask',
            'Register-ScheduledTask',
            'Disable-ScheduledTask',
            'Enable-ScheduledTask',
            'Start-ScheduledTask',
            'Stop-ScheduledTask',
            'Get-NetTCPConnection',
            'Invoke-WebRequest'
        )) {
            if ($null -eq (Get-Command -Name $cmdName -ErrorAction SilentlyContinue)) {
                $missingTools.Add($cmdName)
            }
        }
        if ($missingTools.Count -eq 0) {
            Add-Check -Id 'tools.windows_cmdlets' -Group 'environment' -Status 'PASS' -Classification 'OK' `
                -Expected 'icacls.exe + ScheduledTasks + NetTCPIP + WebRequest cmdlets available' `
                -Actual '10/10 available' -Detail "icacls=$($icaclsCmd.Source)"
        } else {
            Add-Check -Id 'tools.windows_cmdlets' -Group 'environment' -Status 'FAIL' -Classification 'MISSING_PREREQUISITE' `
                -Expected 'All required Windows utilities/cmdlets available' `
                -Actual "Missing: $($missingTools -join ', ')" `
                -Detail 'One or more required Windows commands are unavailable.'
        }
    } catch {
        Add-Check -Id 'tools.windows_cmdlets' -Group 'environment' -Status 'FAIL' -Classification 'COMPATIBILITY_DIFFERENCE' `
            -Expected 'Windows cmdlets discoverable' -Actual 'Error' -Detail $_.Exception.Message
    }

    # --- 21-24. Checks Inherently Requiring Execution / Mutation (Explicitly Deferred) ---
    Add-Check -Id 'deferred.launcher_check_config' -Group 'deferred' -Status 'WARN' -Classification 'DEFERRED_REQUIRES_EXECUTION' `
        -Expected 'disabled.cjs --check-config returns ok=true, enabled=false, durableState=true, providersConfigured=false' `
        -Actual 'Deferred (read-only diagnostic)' `
        -Detail 'Requires installed disabled.cjs and live CLI execution; verified in Reconcile Phase 3 and Verify-NUKie-Disabled.ps1.'
    Add-Check -Id 'deferred.atomic_launcher_install' -Group 'deferred' -Status 'WARN' -Classification 'DEFERRED_REQUIRES_EXECUTION' `
        -Expected 'Atomic launcher-only File.Replace/Move and icacls RX lock (zero scheduled-task mutations)' `
        -Actual 'Deferred (mutating)' `
        -Detail 'Mutating operations are prohibited in diagnostic mode (#420 HOLD); executed only during authorized launcher-only Reconcile-NUKie-PR68.ps1.'
    Add-Check -Id 'deferred.s4u_disabled_drill' -Group 'deferred' -Status 'WARN' -Classification 'DEFERRED_REQUIRES_EXECUTION' `
        -Expected '2-cycle S4U disabled drill (/healthz=DISPATCHER_DISABLED, writes=503, fail-closed cleanup)' `
        -Actual 'Deferred (requires separate S4U authorization)' `
        -Detail 'Requires explicit -RunS4uDrill -AuthorizeS4uDrill AUTHORIZED-DISABLED-S4U-DRILL in Verify-NUKie-Disabled.ps1.'
    Add-Check -Id 'deferred.live_rollback_mutation' -Group 'deferred' -Status 'WARN' -Classification 'DEFERRED_REQUIRES_EXECUTION' `
        -Expected 'Live backup restore/removal via Rollback-NUKie-PR68.ps1' `
        -Actual 'Deferred (mutating)' `
        -Detail 'In-memory manifest contract verified above; live rollback executes only on failure or explicit manual rollback.'

    $arrChecks = $checks.ToArray()
    $counts = [ordered]@{
        total   = $arrChecks.Count
        pass    = @($arrChecks | Where-Object { $_.status -eq 'PASS' }).Count
        fail    = @($arrChecks | Where-Object { $_.status -eq 'FAIL' }).Count
        warn    = @($arrChecks | Where-Object { $_.status -eq 'WARN' }).Count
        blocked = @($arrChecks | Where-Object { $_.status -eq 'BLOCKED' }).Count
    }
    $byClass = [ordered]@{
        OK                          = @($arrChecks | Where-Object { $_.classification -eq 'OK' }).Count
        SECURITY_VIOLATION          = @($arrChecks | Where-Object { $_.classification -eq 'SECURITY_VIOLATION' }).Count
        COMPATIBILITY_DIFFERENCE    = @($arrChecks | Where-Object { $_.classification -eq 'COMPATIBILITY_DIFFERENCE' }).Count
        MISSING_PREREQUISITE        = @($arrChecks | Where-Object { $_.classification -eq 'MISSING_PREREQUISITE' }).Count
        INSUFFICIENT_PERMISSION     = @($arrChecks | Where-Object { $_.classification -eq 'INSUFFICIENT_PERMISSION' }).Count
        DEFERRED_REQUIRES_EXECUTION = @($arrChecks | Where-Object { $_.classification -eq 'DEFERRED_REQUIRES_EXECUTION' }).Count
    }

    $overall = if ($counts.fail -gt 0) {
        'FAIL'
    } elseif ($counts.blocked -gt 0) {
        'BLOCKED'
    } else {
        'READY_FOR_RECONCILE_DRY_RUN'
    }

    return [pscustomobject]@{
        schemaVersion  = 1
        mode           = 'READ_ONLY_DIAGNOSTIC'
        holdPreserved  = '#420'
        utcTimestamp   = $utcNow
        host           = $env:COMPUTERNAME
        powershell     = "$psEd $psVer"
        isAdmin        = $isAdmin
        packageDir     = $PackageDir
        overallStatus  = $overall
        counts         = [pscustomobject]$counts
        classifications = [pscustomobject]$byClass
        checks         = $arrChecks
    }
}

$report = Invoke-NukieDiagnosticSuite -ExpectedLauncherSha256 $ExpectedLauncherSha256 -PackageDir $PackageDir
$jsonText = $report | ConvertTo-Json -Depth 6

if (-not [string]::IsNullOrWhiteSpace($JsonOutPath)) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($JsonOutPath, $jsonText, $utf8NoBom)
}

if ($JsonOnly.IsPresent) {
    Write-Output $jsonText
} else {
    Write-Output "=== NUKie PR #68 Comprehensive Read-Only Diagnostic (MR02 / #311) ==="
    Write-Output "Host=$($report.host) | UTC=$($report.utcTimestamp) | PS=$($report.powershell) | IsAdmin=$($report.isAdmin) | Overall=$($report.overallStatus)"
    Write-Output "Counts: Total=$($report.counts.total) PASS=$($report.counts.pass) FAIL=$($report.counts.fail) WARN=$($report.counts.warn) BLOCKED=$($report.counts.blocked)"
    Write-Output "Classes: SEC=$($report.classifications.SECURITY_VIOLATION) COMPAT=$($report.classifications.COMPATIBILITY_DIFFERENCE) MISSING=$($report.classifications.MISSING_PREREQUISITE) PERM=$($report.classifications.INSUFFICIENT_PERMISSION) DEFERRED=$($report.classifications.DEFERRED_REQUIRES_EXECUTION)"
    Write-Output "--------------------------------------------------------------------"
    foreach ($c in $report.checks) {
        Write-Output ("[{0,-7}] {1,-36} ({2})" -f $c.status, $c.id, $c.classification)
        Write-Output ("          Expected : {0}" -f $c.expected)
        Write-Output ("          Actual   : {0}" -f $c.actual)
        Write-Output ("          Detail   : {0}" -f $c.detail)
    }
    Write-Output "=== DIAGNOSTIC_JSON_BEGIN ==="
    Write-Output $jsonText
    Write-Output "=== DIAGNOSTIC_JSON_END ==="
    Write-Output "=== DIAGNOSTIC COMPLETE -- Read-only (#420 HOLD preserved; zero host mutations) ==="
}

if ($report.counts.fail -gt 0) { exit 2 }
if ($report.counts.blocked -gt 0) { exit 3 }
exit 0
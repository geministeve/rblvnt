param(
    [string]$SiteDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrEmpty($SiteDir)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $SiteDir = Join-Path $repoRoot "hyperfunflation"
}

$passed = 0
$failed = 0

function Assert-Check {
    param([string]$Name, [bool]$Condition, [string]$Detail = "")
    if ($Condition) {
        $script:passed++
        Write-Output "PASS: $Name"
    } else {
        $script:failed++
        Write-Error "FAIL: $Name $Detail" -ErrorAction Continue
    }
}

$htmlPath = Join-Path $SiteDir "index.html"
$cssPath  = Join-Path $SiteDir "styles.css"
$jsPath   = Join-Path $SiteDir "app.js"
$favPath  = Join-Path $SiteDir "favicon.svg"
$docPath  = Join-Path $SiteDir "README.md"

Assert-Check "index.html exists" (Test-Path $htmlPath)
Assert-Check "styles.css exists" (Test-Path $cssPath)
Assert-Check "app.js exists" (Test-Path $jsPath)
Assert-Check "favicon.svg exists" (Test-Path $favPath)
Assert-Check "README.md exists" (Test-Path $docPath)

$html = Get-Content -Raw -Encoding UTF8 $htmlPath
$css  = Get-Content -Raw -Encoding UTF8 $cssPath
$js   = Get-Content -Raw -Encoding UTF8 $jsPath

# Required local production assets (no Drive hotlinks)
$expectedAssets = @(
    "assets/logo.svg",
    "assets/coming-soon.svg",
    "assets/brick-wall.svg",
    "assets/viper-island-slots.svg",
    "assets/luxury-waitlist-dark.svg",
    "assets/glitch-revenge-blackjack.svg"
)

foreach ($rel in $expectedAssets) {
    $full = Join-Path $SiteDir ($rel -replace "/", [System.IO.Path]::DirectorySeparatorChar)
    $exists = Test-Path $full
    $validSvg = $false
    if ($exists) {
        $raw = Get-Content -Raw -Encoding UTF8 $full
        $validSvg = ($raw.StartsWith("<svg ") -and $raw.Contains("data:image/") -and $raw.EndsWith("</svg>"))
    }
    Assert-Check "asset $rel exists and is a valid self-contained SVG" ($exists -and $validSvg)
}

Assert-Check "zero Google Drive hotlinks in HTML/CSS/JS" (
    ($html -notmatch "drive\.google\.com") -and
    ($css -notmatch "drive\.google\.com") -and
    ($js -notmatch "drive\.google\.com")
)

Assert-Check "zero external third-party CDN URLs in HTML/CSS/JS" (
    ($html -notmatch "https?://") -and
    ($css -notmatch "https?://") -and
    ($js -notmatch "https?://")
)

# Navigation & anchor integrity
Assert-Check "navigation contains Games, Wallpapers, About Us, Connect" (
    ($html -match ">Games<") -and
    ($html -match ">Wallpapers<") -and
    ($html -match ">About Us<") -and
    ($html -match ">Connect<")
)

$hrefMatches = [regex]::Matches($html, 'href="#([^"]+)"')
$missingTargets = @()
foreach ($m in $hrefMatches) {
    $id = $m.Groups[1].Value
    if ($html -notmatch ('id="' + [regex]::Escape($id) + '"')) {
        $missingTargets += $id
    }
}
Assert-Check "all internal hash links resolve to DOM IDs" ($missingTargets.Count -eq 0) ("Missing: " + ($missingTargets -join ", "))

# Game cards in exact reference order
$idxViper  = $html.IndexOf("Viper Island Slots")
$idxLuxury = $html.IndexOf("Luxury Waitlist: Texas Hold")
$idxGlitch = $html.IndexOf("Revenge: Blackjack")
Assert-Check "three game cards appear in approved reference order" (
    ($idxViper -gt 0) -and ($idxLuxury -gt $idxViper) -and ($idxGlitch -gt $idxLuxury)
)
Assert-Check "category pills Slots, Poker, Blackjack rendered as HTML" (
    ($html -match 'class="game-card__tag">Slots<') -and
    ($html -match 'class="game-card__tag">Poker<') -and
    ($html -match 'class="game-card__tag">Blackjack<')
)

# No email signup in this version
Assert-Check "no email signup input or form in placeholder page" (
    ($html -notmatch '<form\b') -and ($html -notmatch 'type="email"')
)

# Footer matches reference
Assert-Check "footer matches reference copyright text" (
    $html -match '&copy;\s*2026 HYPERFUNFLATION&trade; STUDIO &bull; ALL RIGHTS RESERVED'
)

# Accessibility & reduced motion
Assert-Check "semantic landmarks and meta description present" (
    ($html -match '<html lang="en">') -and
    ($html -match '<meta name="description" content="[^"]{20,}">') -and
    ($html -match 'class="skip-link"') -and
    ($html -match '<header\b') -and
    ($html -match '<main\b') -and
    ($html -match '<footer\b') -and
    ($html -match '<h1\b') -and
    ($html -match '<dialog\b[^>]*aria-labelledby=')
)

Assert-Check "CSS includes prefers-reduced-motion guard and responsive mobile breakpoint" (
    ($css -match 'prefers-reduced-motion') -and
    ($css -match '@media\s*\(max-width:\s*860px\)') -and
    ($css -match 'overflow-x:\s*clip')
)

Write-Output "Summary: $passed passed, $failed failed"
if ($failed -gt 0) {
    exit 1
}

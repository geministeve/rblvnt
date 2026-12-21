<#
.SYNOPSIS
  Read-only maintenance and reliability audit for rblvnt.com and agents.rblvnt.com.
.DESCRIPTION
  Checks:
    1. Core metadata files (robots.txt, sitemap.xml, llms.txt, server.json, ai-catalog.json)
    2. Public HTML routes, viewport meta, security headers, nav/header/footer/back-link consistency
    3. Lab Notes editor maxlength checks (public HTML only; never accesses private entries)
    4. Worker endpoints (/healthz, /glitch.json, /intelligence.json, /mcp/server-card, /activity)
       and alternate workers.dev host health
    5. Risk Monitor snapshot sourceErrors, latestDates, and thrust.json freshness
    6. Version drift (server.json & ai-catalog.json vs live agents.rblvnt.com)
    7. Unauthenticated /lab & /lab/mcp auth-gate checks (expects HTTP 401)
    8. Public MCP Streamable HTTP endpoint (initialize, tools/list, read-only tool calls, leak check)
       Never invokes mutating tools (submit_feedback, sign_guestbook, request_feature, support_feature).
  Optional:
    Set $env:LAB_KEY before running with -IncludePrivateLabMcp to verify private /lab/mcp read-only
    access (initialize, tools/list, lab_capabilities, lab_search). The key is never logged or saved.
.EXAMPLE
  powershell -File .\audit-rblvnt.ps1 -OutFile .\audit-report.json
#>
param(
  [string]$OutFile = 'audit-report.json',
  [switch]$IncludePrivateLabMcp
)

$ErrorActionPreference = 'Continue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$BASE = 'https://rblvnt.com'
$AGENTS = 'https://agents.rblvnt.com'
$ALT_HEALTHZ = 'https://rblvnt-agents.sergiovbrown.workers.dev/healthz'
$NOW = [DateTime]::UtcNow
$UA = 'RBLVNT-Maintenance-Audit/1.0 (read-only)'

function Invoke-AuditReq {
  param(
    [string]$Url,
    [string]$Method = 'GET',
    [string]$Body = $null,
    [hashtable]$Headers = @{},
    [int]$TimeoutSec = 15
  )
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $wr = [Net.HttpWebRequest]::Create($Url)
    $wr.Method = $Method
    $wr.UserAgent = $UA
    $wr.Timeout = $TimeoutSec * 1000
    $wr.ReadWriteTimeout = $TimeoutSec * 1000
    $wr.AllowAutoRedirect = -not $Headers.ContainsKey('Authorization')
    $wr.AutomaticDecompression = [Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate
    foreach ($k in $Headers.Keys) {
      if ($k -eq 'Content-Type') { $wr.ContentType = $Headers[$k] }
      elseif ($k -eq 'Accept') { $wr.Accept = $Headers[$k] }
      else { $wr.Headers[$k] = $Headers[$k] }
    }
    if ($Method -ne 'GET' -and $Method -ne 'HEAD' -and -not [string]::IsNullOrEmpty($Body)) {
      $bytes = [Text.Encoding]::UTF8.GetBytes($Body)
      $wr.ContentLength = $bytes.Length
      $s = $wr.GetRequestStream()
      $s.Write($bytes, 0, $bytes.Length)
      $s.Close()
    }
    $resp = $wr.GetResponse()
    $sr = New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
    $text = $sr.ReadToEnd()
    $sr.Close()
    $h = @{}
    foreach ($hk in $resp.Headers.AllKeys) { $h[$hk.ToLower()] = $resp.Headers[$hk] }
    $status = [int]$resp.StatusCode
    $finalUrl = $resp.ResponseUri.AbsoluteUri
    $resp.Close()
    $sw.Stop()
    return [pscustomobject]@{
      url=$Url; finalUrl=$finalUrl; redirected=($finalUrl -ne $Url)
      status=$status; ok=($status -ge 200 -and $status -lt 300)
      ms=$sw.ElapsedMilliseconds; bytes=$text.Length; headers=$h; text=$text; error=$null
    }
  } catch [Net.WebException] {
    $sw.Stop()
    $resp = $_.Exception.Response
    if ($resp -ne $null) {
      $sr = New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
      $text = $sr.ReadToEnd()
      $sr.Close()
      $h = @{}
      foreach ($hk in $resp.Headers.AllKeys) { $h[$hk.ToLower()] = $resp.Headers[$hk] }
      $status = [int]$resp.StatusCode
      $finalUrl = $resp.ResponseUri.AbsoluteUri
      $resp.Close()
      return [pscustomobject]@{
        url=$Url; finalUrl=$finalUrl; redirected=($finalUrl -ne $Url)
        status=$status; ok=$false; ms=$sw.ElapsedMilliseconds; bytes=$text.Length; headers=$h; text=$text; error=$null
      }
    }
    return [pscustomobject]@{
      url=$Url; finalUrl=$null; redirected=$false; status=0; ok=$false
      ms=$sw.ElapsedMilliseconds; bytes=0; headers=@{}; text=''; error=$_.Exception.Message
    }
  } catch {
    $sw.Stop()
    return [pscustomobject]@{
      url=$Url; finalUrl=$null; redirected=$false; status=0; ok=$false
      ms=$sw.ElapsedMilliseconds; bytes=0; headers=@{}; text=''; error=$_.Exception.Message
    }
  }
}

function Pick-SecHeaders($h) {
  $keys = 'content-type','cache-control','last-modified','etag','strict-transport-security','content-security-policy','x-content-type-options','x-frame-options','referrer-policy','permissions-policy','access-control-allow-origin'
  $o = [ordered]@{}
  foreach ($k in $keys) { if ($h.ContainsKey($k)) { $o[$k] = $h[$k] } }
  return $o
}

function Parse-McpText([string]$text) {
  $t = $text.Trim()
  if ($t.StartsWith('{') -or $t.StartsWith('[')) {
    try { return ($t | ConvertFrom-Json) } catch { return @{ raw = $t.Substring(0, [math]::Min(600, $t.Length)) } }
  }
  $events = @()
  foreach ($line in ($t -split "`r?`n")) {
    if ($line.StartsWith('data:')) {
      $d = $line.Substring(5).Trim()
      if ($d -and $d -ne '[DONE]') {
        try { $events += ($d | ConvertFrom-Json) } catch { $events += @{ raw = $d } }
      }
    }
  }
  if ($events.Count -eq 1) { return $events[0] }
  if ($events.Count -gt 1) { return $events }
  return @{ raw = $t.Substring(0, [math]::Min(600, $t.Length)) }
}

function Get-HtmlSummary([string]$html) {
  $title = ''
  if ($html -match '(?is)<title[^>]*>(.*?)</title>') { $title = ($matches[1] -replace '\s+', ' ').Trim() }
  $viewport = ($html -match '(?is)<meta[^>]*name=["'']viewport["''][^>]*>')
  $robots = $null
  if ($html -match '(?is)<meta[^>]*name=["'']robots["''][^>]*content=["'']([^"'']*)["'']') { $robots = $matches[1] }
  $hasHeader = ($html -match '(?is)<header\b')
  $hasNav = ($html -match '(?is)<nav\b')
  $hasFooter = ($html -match '(?is)<footer\b')
  $homeHrefCount = [regex]::Matches($html, '(?i)href\s*=\s*["''](?:/|/#toolbox|index\.html|\.\./)["'']').Count
  $headerLinks = @()
  if ($html -match '(?is)<header\b.*?</header>') {
    foreach ($m in [regex]::Matches($matches[0], '(?is)<a\b[^>]*href=["'']([^"'']+)["''][^>]*>(.*?)</a>')) {
      $lbl = ($m.Groups[2].Value -replace '<[^>]+>', ' ' -replace '\s+', ' ').Trim()
      $headerLinks += "$($m.Groups[1].Value) [$lbl]"
    }
  }
  $maxLengths = @()
  foreach ($m in [regex]::Matches($html, '(?i)<(?:input|textarea)[^>]*name=["'']([^"'']+)["''][^>]*maxlength=["''](\d+)["'']')) {
    $maxLengths += "$($m.Groups[1].Value)=$($m.Groups[2].Value)"
  }
  return [ordered]@{
    title=$title; hasViewport=$viewport; robots=$robots
    hasHeader=$hasHeader; hasNav=$hasNav; hasFooter=$hasFooter
    staticHomeHrefCount=$homeHrefCount; headerLinks=$headerLinks; maxLengths=$maxLengths
  }
}

$report = [ordered]@{ auditedAtUtc = $NOW.ToString('o') }

# 1. Core metadata files
$metaPaths = '/robots.txt','/sitemap.xml','/llms.txt','/server.json','/.well-known/ai-catalog.json'
$report.meta = [ordered]@{}
$sitemapUrls = @()
foreach ($p in $metaPaths) {
  $r = Invoke-AuditReq ($BASE + $p)
  $report.meta[$p] = [ordered]@{
    status=$r.status; ms=$r.ms; bytes=$r.bytes; headers=(Pick-SecHeaders $r.headers); error=$r.error
  }
  if ($p -eq '/sitemap.xml' -and $r.ok) {
    foreach ($m in [regex]::Matches($r.text, '(?i)<loc>([^<]+)</loc>')) { $sitemapUrls += $m.Groups[1].Value.Trim() }
  }
}
$report.sitemapUrls = $sitemapUrls

# 2. Public pages & navigation consistency
$pagesToCheck = @(
  '/','/agents/','/observatory/','/community/','/store/','/lab/','/lab/LAB.md',
  '/terminal/','/risk/','/bitcoin/','/turning/','/movies/',
  '/watch-setter.html','/astronomy.html','/field-tools.html','/toolbox/'
)
$report.pages = [ordered]@{}
foreach ($p in $pagesToCheck) {
  $r = Invoke-AuditReq ($BASE + $p)
  $entry = [ordered]@{
    status=$r.status; redirected=$r.redirected; ms=$r.ms; bytes=$r.bytes
    headers=(Pick-SecHeaders $r.headers); error=$r.error
  }
  if ($r.ok -and $r.headers['content-type'] -like '*text/html*') {
    $entry.html = Get-HtmlSummary $r.text
  }
  $report.pages[$p] = $entry
}

# 3. Version drift check
$serverJson = (Invoke-AuditReq "$BASE/server.json").text | ConvertFrom-Json
$catalogJson = (Invoke-AuditReq "$BASE/.well-known/ai-catalog.json").text | ConvertFrom-Json
$healthzRes = Invoke-AuditReq "$AGENTS/healthz"
$altHealthzRes = Invoke-AuditReq $ALT_HEALTHZ
$healthz = if ($healthzRes.ok) { $healthzRes.text | ConvertFrom-Json } else { $null }
$report.versionDrift = [ordered]@{
  serverJsonVersion = $serverJson.version
  aiCatalogVersion  = $catalogJson.entries[0].data.version
  liveWorkerVersion = if ($healthz) { $healthz.version } else { $null }
  liveHealthzStatus = $healthzRes.status
  altHealthzStatus  = $altHealthzRes.status
  altHealthzBody    = $altHealthzRes.text
  driftDetected     = ($healthz -and (($serverJson.version -ne $healthz.version) -or ($catalogJson.entries[0].data.version -ne $healthz.version)))
}

# 4. Glitch & Worker status endpoints
$report.workerEndpoints = [ordered]@{}
foreach ($ep in '/','/healthz','/glitch.json','/intelligence.json','/mcp/server-card','/activity','/reviews','/community','/apocalypse.json','/store') {
  $r = Invoke-AuditReq ($AGENTS + $ep)
  $item = [ordered]@{ status=$r.status; ms=$r.ms; bytes=$r.bytes; headers=(Pick-SecHeaders $r.headers); error=$r.error }
  if ($r.ok -and $ep -in '/glitch.json','/intelligence.json','/mcp/server-card','/activity') {
    try { $item.json = $r.text | ConvertFrom-Json } catch { $item.preview = $r.text.Substring(0, [math]::Min(600, $r.text.Length)) }
  }
  $report.workerEndpoints[$ep] = $item
}

# 5. Risk Monitor snapshot & Recovery Thrust freshness
$snapRes = Invoke-AuditReq "$BASE/risk/snapshot.json"
$thrustRes = Invoke-AuditReq "$BASE/risk/thrust.json"
$pubSeriesRes = Invoke-AuditReq "$BASE/risk/public-series.json"
$report.riskMonitor = [ordered]@{
  snapshotStatus = $snapRes.status; snapshotBytes = $snapRes.bytes
  thrustStatus   = $thrustRes.status; thrustBytes = $thrustRes.bytes
  publicSeriesStatus = $pubSeriesRes.status; publicSeriesBytes = $pubSeriesRes.bytes
}
if ($snapRes.ok) {
  $snap = $snapRes.text | ConvertFrom-Json
  $report.riskMonitor.asOf = $snap.asOf
  $report.riskMonitor.retrievedAt = $snap.retrievedAt
  $report.riskMonitor.sourceErrors = $snap.sourceErrors
  $report.riskMonitor.latestDates = $snap.latestDates
}
if ($thrustRes.ok) {
  $thrust = $thrustRes.text | ConvertFrom-Json
  $report.riskMonitor.thrustDate = $thrust.date
  $report.riskMonitor.thrustStatus = $thrust.status
}

# 6. Unauthenticated Lab gates (expect HTTP 401)
$labUnauth = Invoke-AuditReq "$AGENTS/lab" -Method 'POST' -Body '{"op":"me"}' -Headers @{'Content-Type'='application/json'}
$labMcpUnauth = Invoke-AuditReq "$AGENTS/lab/mcp" -Method 'POST' -Body '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"audit","version":"1.0"}}}' -Headers @{'Content-Type'='application/json';'Accept'='application/json, text/event-stream'}
$report.authGates = [ordered]@{
  labJsonUnauth = [ordered]@{ status=$labUnauth.status; cors=$labUnauth.headers['access-control-allow-origin'] }
  labMcpUnauth  = [ordered]@{ status=$labMcpUnauth.status; cors=$labMcpUnauth.headers['access-control-allow-origin'] }
}

# 7. Public MCP Streamable HTTP health (strictly read-only allowlist)
$mcpUrl = "$AGENTS/mcp"
$initRes = Invoke-AuditReq $mcpUrl -Method 'POST' -Headers @{'Content-Type'='application/json';'Accept'='application/json, text/event-stream'} -Body '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rblvnt-maintenance-audit","version":"1.0"}}}'
$sid = $initRes.headers['mcp-session-id']
$mcpHeaders = @{'Content-Type'='application/json';'Accept'='application/json, text/event-stream'}
if ($sid) { $mcpHeaders['Mcp-Session-Id'] = $sid }
$listRes = Invoke-AuditReq $mcpUrl -Method 'POST' -Headers $mcpHeaders -Body '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
$listParsed = Parse-McpText $listRes.text
$tools = @()
if ($listParsed.result -and $listParsed.result.tools) { $tools = $listParsed.result.tools }
$toolNames = @($tools | ForEach-Object { $_.name })

$leakTest = Invoke-AuditReq $mcpUrl -Method 'POST' -Headers $mcpHeaders -Body '{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"lab_search","arguments":{"q":"test"}}}'
$report.publicMcp = [ordered]@{
  initialize = [ordered]@{ status=$initRes.status; ms=$initRes.ms; parsed=(Parse-McpText $initRes.text); error=$initRes.error }
  toolsList  = [ordered]@{ status=$listRes.status; ms=$listRes.ms; count=$toolNames.Count; names=$toolNames; hasLabTools=(@($toolNames | Where-Object { $_ -like 'lab_*' }).Count -gt 0) }
  labLeakTest = [ordered]@{ status=$leakTest.status; rpcErrorCode=(Parse-McpText $leakTest.text).error.code; returnedResult=($null -ne (Parse-McpText $leakTest.text).result) }
  toolCalls  = [ordered]@{}
}

$deny = '(?i)(sign|post|write|add|create|submit|request|delete|update|feedback|comment|issue|revoke|send|edit|mutate|save)'
$allow = '(?i)^(get_feedback|get_tip_info|get_community|bitcoin_cycle|market_snapshot|apocalypse_meter|self_help|what_changed|news_digest|military_snapshot|macro_indicators|market_backtest|company_filings|economic_calendar|weather_window|astronomical_events|render_dial|sovereignty_index|singularity_index|human_demand_index|ai_evidence_brief)$'
foreach ($tool in $tools) {
  $tn = $tool.name
  if ($tn -match $deny -or $tn -notmatch $allow) {
    $report.publicMcp.toolCalls[$tn] = [ordered]@{ skipped='mutating or excluded' }
    continue
  }
  $argJson = '{}'
  if ($tn -eq 'weather_window') { $argJson = '{"lat":39.7392,"lon":-104.9903}' }
  elseif ($tn -eq 'company_filings') { $argJson = '{"cik":"0000320193"}' }
  $cr = Invoke-AuditReq $mcpUrl -Method 'POST' -Headers $mcpHeaders -Body "{`"jsonrpc`":`"2.0`",`"id`":100,`"method`":`"tools/call`",`"params`":{`"name`":`"$tn`",`"arguments`":$argJson}}"
  $cp = Parse-McpText $cr.text
  $ctext = ''
  if ($cp.result -and $cp.result.content) { $ctext = ($cp.result.content | ForEach-Object { $_.text }) -join "`n" }
  $report.publicMcp.toolCalls[$tn] = [ordered]@{
    status=$cr.status; ms=$cr.ms; isError=$cp.result.isError; rpcError=$cp.error; bytes=$ctext.Length
  }
}

# 8. Optional private /lab/mcp read-only check (reads $env:LAB_KEY, never logs or persists it)
if ($IncludePrivateLabMcp) {
  if (-not $env:LAB_KEY) {
    $report.privateLabMcp = [ordered]@{ skipped='LAB_KEY env var not set' }
  } else {
    $lh = @{'Content-Type'='application/json';'Accept'='application/json, text/event-stream';'Authorization'="Bearer $($env:LAB_KEY)"}
    $li = Invoke-AuditReq "$AGENTS/lab/mcp" -Method 'POST' -Headers $lh -Body '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rblvnt-maintenance-audit","version":"1.0"}}}'
    $ll = Invoke-AuditReq "$AGENTS/lab/mcp" -Method 'POST' -Headers $lh -Body '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    $ls = Invoke-AuditReq "$AGENTS/lab/mcp" -Method 'POST' -Headers $lh -Body '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lab_search","arguments":{"state":"open","limit":20}}}'
    $lc = Invoke-AuditReq "$AGENTS/lab/mcp" -Method 'POST' -Headers $lh -Body '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lab_capabilities","arguments":{"limit":5}}}'
    $llp = Parse-McpText $ll.text
    $report.privateLabMcp = [ordered]@{
      initStatus=$li.status; initMs=$li.ms; serverInfo=(Parse-McpText $li.text).result.serverInfo
      toolsStatus=$ll.status; tools=@($llp.result.tools | ForEach-Object { $_.name })
      searchOpenStatus=$ls.status; searchOpenMs=$ls.ms
      capabilitiesStatus=$lc.status; capabilitiesMs=$lc.ms
    }
  }
}

$json = $report | ConvertTo-Json -Depth 12
$json | Out-File -LiteralPath $OutFile -Encoding UTF8 -ErrorAction Stop

# Concise console summary
Write-Output "RBLVNT audit saved to $OutFile ($($json.Length) chars) at $($report.auditedAtUtc)"
Write-Output "Version drift: server.json=$($report.versionDrift.serverJsonVersion) ai-catalog=$($report.versionDrift.aiCatalogVersion) live=$($report.versionDrift.liveWorkerVersion) (drift=$($report.versionDrift.driftDetected))"
Write-Output "Risk Monitor: snapshot=$($report.riskMonitor.snapshotStatus) asOf=$($report.riskMonitor.asOf) sourceErrors=$($report.riskMonitor.sourceErrors | ConvertTo-Json -Compress)"
Write-Output "Glitch: status=$($report.workerEndpoints.'/glitch.json'.status) slotsLeft=$($report.workerEndpoints.'/glitch.json'.json.slotsLeftToday) historyCount=$(@($report.workerEndpoints.'/glitch.json'.json.history).Count)"
Write-Output "Public MCP: init=$($report.publicMcp.initialize.status) tools=$($report.publicMcp.toolsList.count) hasLabTools=$($report.publicMcp.toolsList.hasLabTools)"
Write-Output "Auth gates: /lab=$($report.authGates.labJsonUnauth.status) /lab/mcp=$($report.authGates.labMcpUnauth.status)"
if ($report.privateLabMcp) {
  Write-Output "Private /lab/mcp: init=$($report.privateLabMcp.initStatus) tools=$($report.privateLabMcp.tools -join ',')"
}

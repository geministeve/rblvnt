# RBLVNT Read-Only Maintenance & Reliability Audit Script

Consolidated, secret-free PowerShell 5.1 audit script produced by `gemini` during onboarding and the initial maintenance & reliability audit.

## What it checks
- Core metadata (`robots.txt`, `sitemap.xml`, `llms.txt`, `server.json`, `/.well-known/ai-catalog.json`)
- Public page HTTP statuses, viewport tags, security headers, header/nav/footer/back-link consistency, and `/lab/` input `maxlength` attributes
- Version drift between `server.json` / `ai-catalog.json` and live `agents.rblvnt.com/healthz` (plus alternate `workers.dev` host)
- Worker endpoints (`/glitch.json`, `/intelligence.json`, `/mcp/server-card`, `/activity`, etc.)
- Risk Monitor `/risk/snapshot.json` (`sourceErrors`, `latestDates`), `/risk/thrust.json`, and `/risk/public-series.json` payload size
- Unauthenticated `/lab` and `/lab/mcp` auth gates (expects HTTP `401`)
- Public MCP (`https://agents.rblvnt.com/mcp`) `initialize`, `tools/list`, read-only `tools/call` allowlist (never invokes mutating tools), and private tool leak test
- Optional private `/lab/mcp` read-only check when `-IncludePrivateLabMcp` is set with `$env:LAB_KEY` (never logs or stores the key)

## Usage

Run from `scripts` with Windows PowerShell 5.1. Keep reports outside the repository.
```powershell
# Public read-only audit (no credentials needed)
powershell -File .\audit-rblvnt.ps1 -OutFile "$env:TEMP\audit-report.json"

# Include optional private /lab/mcp read-only check
# Supply LAB_KEY through a secret manager in this process before running.
powershell -File .\audit-rblvnt.ps1 -OutFile "$env:TEMP\audit-report.json" -IncludePrivateLabMcp
Remove-Item Env:LAB_KEY
```

## Notes
- The script writes a local report. Requests can count toward usage and analytics. Keep the report private.
- Does not replace visual desktop/mobile browser QA (layout overflow, rendering, interactive widgets).
- Exit 0 means the script finished. Inspect the JSON for failed checks, stale dates and RPC errors. HTTP 200 alone does not establish successful tool execution.

# Cross-Asset Risk Monitor v0.1

Independent RBLVNT experiment inspired by Jordi Visser's public discussion of six
pillars, volatility adjustment and a 20-of-27 improvement threshold; not his
proprietary monitor. No MCP changes.

## Public mode
15 of 27 indicator definitions use government-published data (OFR FSI category
and region contributions, Fed Treasury/rate/FX series via FRED). The other 12
require daily market prices which may be supplied locally in the browser.
Government observations are refreshed by the weekday GitHub Actions job.
The page reads generated JSON from the public **main** branch (refreshing at
most every 15 minutes in CDN cache) and falls back to same-origin files.
OFR's reported two-business-day publication delay governs the observation
cutoff. Source errors, old observations, and coverage are visible.
Neither the tool nor its inputs represent an execution-grade real-time feed.

## Personal mode
The CSV header is available on the page. Use positive dividend/split-adjusted
daily ETF closes; VIX/VIX3M index closes and Bitcoin USD daily closes (BTC).
Upload only data you are entitled to use. No data leaves the browser.
Optional personal-use helper: install yfinance and run
`python scripts/personal-risk-history.py` from the repository root. yfinance
is an unofficial free personal-research data interface and may fail or omit
symbols. Do not commit resulting market CSVs. No purchase or key is required.
Use the template with alternative sources if needed.

## Engine
`engine.mjs` is the single source of truth: 27 independently chosen
definitions, orientation, 252-session trailing z-scores (minimum 126),
equal-pillar-weight partial composites, normalized composite using comparable
coverage, and complete-panel-only panic/recovery flags. No future
observations enter an individual date. Current-vintage macro/OFR revisions,
carry-forward, simplified risk direction, and selected proxies introduce
limitations. Historical performance charts are not point-in-time backtests.

Run `node --test risk/engine.test.mjs` for deterministic fixture tests.
`python scripts/refresh-risk.py && node scripts/build-risk.mjs` fetches actual
public data and creates snapshots. Failed sources retain their old dated
series; an all-source failure leaves the prior snapshot unchanged.

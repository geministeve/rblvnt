# Cross-Asset Risk Monitor v0.3

Independent RBLVNT experiment inspired by Jordi Visser's public discussion of six
pillars, volatility adjustment and a 20-of-27 improvement threshold; not his
proprietary monitor. Website only; no MCP changes.

## Public mode — 27 definitions, no keys or paid feeds

The original 15 public definitions remain intact. Twelve previously local-only
market-price definitions have distinct, explicitly labeled public substitutes:

| Original local input | Public alternative | Source |
|---|---|---|
| Leveraged loans / T-bills | 7-day A2/P2 minus AA nonfinancial commercial paper | Fed CP / FRED |
| Investment-grade / Treasuries | 7-day AA paper minus EFFR | Fed CP / FRED and NY Fed |
| VIX | VIX futures asset-manager net positioning, reversed | CFTC TFF |
| VIX / VIX3M | OFR volatility contribution minus its previous 60-session mean | Treasury OFR |
| SPY realized volatility | 20-session standard deviation of changes in OFR equity valuation contribution | Treasury OFR |
| Sector return dispersion | Dispersion of five sector futures' 20-session net-position-share changes | CFTC TFF |
| Sector return correlation | Mean pairwise correlation of changes across 12 distinct CFTC reports for four broad equity indexes | CFTC TFF |
| Regional banks / market | Financial sector vs S&P 500 futures net positioning | CFTC TFF |
| Equal / cap weight | Equal-weight average of sector futures net positioning | CFTC TFF |
| Small / large caps | Russell 2000 vs S&P 500 futures net positioning | CFTC TFF |
| High beta / low vol | Financial, industrial, technology vs staples and utilities positioning | CFTC TFF |
| Bitcoin price | CME standard Bitcoin futures net positioning | CFTC TFF |

CFTC positioning = 100 × (asset-manager long minus short contracts) / open interest.
This is **not a substitute for executable market prices**, or the exact original
ETF model. The assumed risk orientations are hypotheses; hedging, basis trades,
position rollovers, shared exposures and changing correlations are limitations.

Sources: [CFTC government information and reuse policy](https://www.cftc.gov/WebPolicy/index.htm);
[CFTC TFF Futures Only](https://publicreporting.cftc.gov/Commitments-of-Traders/TFF-Futures-Only/gpe5-46if);
[Board of Governors 7-day A2/P2](https://fred.stlouisfed.org/series/RIFSPPNA2P2D07NB);
[7-day AA series](https://fred.stlouisfed.org/series/RIFSPPNAAD07NB);
[H.10 direct country data](https://www.federalreserve.gov/Releases/H10/hist/);
[US Treasury OFR FSI](https://www.financialresearch.gov/financial-stress-index/).
The two new FRED commercial paper series are Board of Governors data labeled
public domain with attribution requested. The CFTC publishes its government
information in the public domain, requesting acknowledgement. No proprietary
ETF, spot Bitcoin or Cboe index price data is downloaded for public mode.

The weekday GitHub Actions job updates the snapshots. H.10 FX is retrieved
directly from the Federal Reserve rather than the intermittent FRED CSV endpoint.
CFTC report dates have a conservative seven-calendar-day publication lag and
17-day maximum report age. Weekly/semiweekly positioning is carried forward,
not interpolated; older reports outside that window are unavailable. These
approximations do not track exact historical publication dates or vintages.
Rolling z-scores use daily aligned sessions, so weekly observations can be
repeated within the baseline. OFR controls the common cutoff. Source errors,
dated stale observations and real coverage (not a hard-coded 27) are visible.

## Original market-price model — private local browser mode

Import a CSV of adjusted daily ETF closes, VIX/VIX3M index closes and BTC/USD from
a source you are entitled to use. This switches to the original set of market
definitions; alternative and market histories are never spliced. Missing
market data remains unavailable. No data leaves the browser.
Optional personal-use helper: install yfinance and run
`python scripts/personal-risk-history.py`. Read provider terms; do not commit
resulting market CSVs.

## Engine and validation

`engine.mjs` retains the trailing 252-session z-score (minimum 126), equal pillar
weights and breadth reporting. Public mode uses the mean of pillar z-scores, without a second composite z-score: there are too few fully comparable historical sessions for reliable restandardization. Dashed chart segments identify partial coverage. Local mode preserves coverage-comparable composite normalization.
Public proxies cannot activate panic or recovery flags. The full local
market risk panel retains the original composite panic threshold and legacy
20-of-27/60-session signal as `legacyRecovery` for research comparisons.
The visible Recovery Thrust is now independent of the composite: 
- Seven daily relative-strength votes across 15 ETF adjusted closes: BKLN/BIL,
  LQD/IEF, KRE/SPY, RSP/SPY, IWM/SPY, SPHB/SPLV and the geometric mean of
  XLF/XLY/XLI relative to XLU/XLP.
- Rising = 1, falling = 0, equal = 0.5. Average the votes; apply a 10-session
  EMA (alpha 2/11). After 30 consecutive daily vote observations, a crossing
  above 0.615 within ten ETF sessions of a reading strictly below 0.40
  fires the experimental thrust.
- No macro, volatility index or Bitcoin history is needed for this signal.
  Missing any ETF close resets warm-up. Its as-of date is the latest complete
  ETF session, independent of the composite's OFR cutoff. History markers
  appear on coincident risk panel dates. Older imports are explicitly dated.
- Adapted from the published Zweig breadth-thrust thresholds, not true
  exchange advance/decline counts. Sparse, potentially overlapping signals,
  imperfect adjustment for ETF distributions, and lack of independent
  validation mean this is a research indicator rather than a trading rule.
  The public card loads risk/thrust.json independently of the proxy gauge.
  Weekdays at 23:43 UTC, scripts/refresh-thrust.mjs fetches Sina daily bars
  and adjustment factors in memory, normalizes splits and reinvests cash changes.
  Only the aggregate score, status, method and signal dates are published.
  A failed refresh retains the dated snapshot. Five days marks it stale.
  A personal CSV overrides the public calculation in the current tab. Histories are current-vintage research, not point-in-time
backtests. No forecast or investment recommendation.

Run `node --test risk/engine.test.mjs`.
`python scripts/refresh-risk.py && node scripts/build-risk.mjs` fetches actual
public observations and creates snapshots. Failed sources retain prior dated
observations; an all-source failure leaves the prior snapshot unchanged.

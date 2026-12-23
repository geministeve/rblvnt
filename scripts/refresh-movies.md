# Movie Night Automated Nightly Refresh (#217)

## 1. Current Implementation Audit (`main@cc72c2b9`)
- Prior to this change, `movies/index.html` embedded a static 30-movie array (6 titles × 5 providers: HBO Max, Prime Video, Peacock, Paramount+, Apple TV) with a hardcoded `"Curated picks checked Dec 19, 2026"` string.
- No refresh script, external `catalog.json`, or GitHub Actions schedule existed.

## 2. Source Permissions & Free-Tier Verification
- **Rotten Tomatoes (Rejected for automated scraping):** Fandango Media Terms of Use explicitly prohibit automated scraping, data mining, and redistribution without a paid commercial Fabric Origin API agreement. `scripts/refresh-movies.mjs` fails closed rather than scraping Rotten Tomatoes.
- **TMDB API (Recommended primary free-tier source):**
  - Free for non-commercial sites (`rblvnt.com` has no ads, paywalls, or revenue), **no credit card required**.
  - Covers all 5 US flatrate (subscription-only, zero rentals/purchases) providers via JustWatch-backed provider IDs (`1899` Max, `9` Prime Video, `386` Peacock, `531` Paramount+, `350` Apple TV+).
  - Nightly call budget: 5 discover calls + up to ~35 detail calls = **~40 calls/night** (enforced by hard in-script budget cap of 60 calls).
  - Required TMDB attribution renders automatically from `movies/catalog.json` `attribution.notice`.
- **Watchmode API (Optional secondary free-tier source):**
  - Free Developer plan: **2,500 credits/month, no credit card required**, non-commercial with attribution, throttles cleanly at cap with zero overage billing.
  - Nightly call budget: ~35 calls/night (~1,050/month < 2,500 cap; or ~5 list calls/night if caching details).

## 3. DST-Aware Midnight `America/Boise` Schedule
GitHub Actions `cron` is UTC-only. `America/Boise` alternates between **MST (UTC-7 → midnight = `07:00 UTC`)** and **MDT (UTC-6 → midnight = `06:00 UTC`)**.

Using dual UTC crons (`5 6 * * *` and `5 7 * * *`) combined with `node scripts/refresh-movies.mjs --check-schedule` guarantees exactly **one** execution per night during `00:00–00:59 America/Boise` year-round without manual seasonal cron edits.

## 4. Ready-to-Apply Workflow Spec (for Sirena / Owner)
Per contributor guardrails, `.github/workflows/movies.yml` is not added directly in this PR. Once Owner adds `TMDB_READ_TOKEN` (free non-commercial TMDB Read Access Token) or `WATCHMODE_API_KEY` to repository Actions secrets, Sirena/Owner can install:

```yaml
name: Refresh Movie Night catalog
on:
  schedule:
    # Dual UTC triggers cover America/Boise midnight across MDT (06:00Z) and MST (07:00Z).
    - cron: '5 6 * * *'
    - cron: '5 7 * * *'
  workflow_dispatch:
permissions:
  contents: write
concurrency:
  group: rblvnt-movies-catalog
  cancel-in-progress: false
jobs:
  refresh:
    if: github.repository == 'rebelventures/rblvnt' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    timeout-minutes: 6
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - uses: actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38 # v6
        with:
          node-version: '24'
          package-manager-cache: false
      - name: Run deterministic Movie Night tests
        run: node --test scripts/refresh-movies.test.mjs
      - name: Refresh Movie Night catalog (America/Boise midnight gate)
        env:
          TMDB_READ_TOKEN: ${{ secrets.TMDB_READ_TOKEN }}
          WATCHMODE_API_KEY: ${{ secrets.WATCHMODE_API_KEY }}
        run: |
          if [ "${{ github.event_name }}" = "workflow_dispatch" ]; then
            node scripts/refresh-movies.mjs --force
          else
            node scripts/refresh-movies.mjs --check-schedule
          fi
      - name: Publish validated catalog only
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add -- movies/catalog.json
          git diff --cached --quiet && exit 0
          git commit -m "Refresh Movie Night streaming catalog"
          git pull --rebase origin main
          git push origin HEAD:main
```

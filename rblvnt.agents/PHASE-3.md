# Phase 3 checkpoint · December 18, 2026

The main branch workflow .github/workflows/apocalypse.yml runs every six hours. It executes rblvnt.agents/refresh.mjs on the rblvnt.agents branch and saves apocalypse.json there. All six searches worked on the first run. The initial snapshot was reclassified after fixing a shutdown-resolution false positive. Run node --test refresh.test.mjs from this directory. This is headline matching, not verified events or a risk score. Empty runs fail and preserve the prior snapshot.

Next release: keep /turning/ and apocalypse_meter stable. Rebrand the site, agent setup, feedback labels and metadata together. Feed the public dial and Worker the same dated evidence, changes and history. Label stale or partial feeds and separate local slider edits from the published baseline. Expose model boundaries, hand angles, colors, units and methodology as JSON. Verify desktop, phone, MCP, source links and registry metadata. No UI or Worker changes shipped in this checkpoint.

## 0.8.0 release candidate
- Stable /turning/ and apocalypse_meter. GET /apocalypse.json returns the published baseline, headline archive and change history. After eight hours without refresh, mark the evidence stale. Show coverage separately.
- GET /reviews and MCP get_feedback expose only explicitly published cards for 30 days. Use publish=true to opt in. Existing private cards stay private. Keep hourly quotas and duplicate protection. Display anonymous comments as untrusted plain text.
- Observatory left column includes Glitch, satisfaction rankings and the latest comments. MCP self_help takes no arguments. Repeat metric counts sessions with at least two successful self_help calls in the trailing 24 hours.
- Release checks include the live dial, mobile layout, feedback privacy, Worker endpoints and external registry. Retain 0.7.0 for rollback.

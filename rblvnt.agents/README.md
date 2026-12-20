# rblvnt.agents

Public MCP over HTTP. Connect to https://agents.rblvnt.com/mcp using POST. GET / lists tools and GET /healthz reports the build. No key or session required. Use a server-side client. Browsers from unrelated origins are rejected.

* bitcoin_cycle returns the last complete UTC close and cycle signals. The custom realized-cap ratio is distinct from RHODL. Keep thresholds aligned with bitcoin/cycle.js.
* market_snapshot accepts an optional market of cash (default) or futures. Check timestamps before using quotes.
* apocalypse_meter describes the illustrative defaults at /turning/. These are not live societal measurements.

From this directory run Node 24.2+ with node --test and node server.js. Local endpoint is http://127.0.0.1:8787/mcp. To check discovery:

    curl -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:8787/mcp

Worker entry point is worker.js, a standalone ES module. Run npx wrangler@4 deploy --dry-run before release. Keep the existing agents.rblvnt.com binding in Cloudflare. Verify version, initialize, tools/list and each tools/call after release. Roll back to the prior Worker version if probes fail.

Tool logs include only the tool name, success and elapsed milliseconds. No durable snapshot store, visitor identification, guestbook or change feed in this version.

## 0.3.0 Observatory
Bind OBS to the dedicated D1 database initialized with schema.sql. GET /activity returns aggregate activity and the latest 12 events rounded to the minute. Use the primary Worker origin. The public page is /observatory/ on the main branch. Counts exclude sessions self-labeled rblvnt-release-check. The MCP session header is optional. A random ID is issued on initialization, and only its hash is stored. This is attribution, never authentication. Activity tables exclude raw client strings, IPs, tokens, arguments and user content. Connection counts are not distinct people. Country counts use edge locations of callers with at least three connections from that country. Data is limited to the last seven days, with physical cleanup in batches on new writes. Activity writes are best effort. If D1 is unavailable the dashboard reports failure and tools remain usable.


## 0.4.0 Discovery and traffic

/activity adds funnel.discovered, attempted and used. Each linked session counts once within the last day. Only attempts following discovery qualify. Success requires a known data tool. Missing session IDs are excluded. Conversion measures observed order, so concurrent requests may be ambiguous.

The optional signals table and time index initialize on demand. Its failure leaves the core report available. Traffic labels are hints from MCP initialization, not identities. Browser headers cannot establish a human operator. ASN totals require three observations. Unknown requests keep only a predefined category. Internal checks retain their previous exclusion.

As of 0.7.0, weekly matching uses a random D1 key unless overridden with ANALYTICS_KEY. Set ANALYTICS_KEY to 'off' to disable matching. GPC and DNT opt out. A rotating seven-day HMAC window bounds linkage. A return means two initializations at least 30 minutes apart in the last day from the same address within one window. Proxies, shared networks and dynamic addresses distort results. Signal rows expire from reports and are removed in batches on writes after seven days. The public feed exposes only aggregates for these signals.

Release the standalone worker.js with the existing OBS binding. Verify /healthz, /activity and all MCP tools. Rollback needs no schema changes.

## 0.5.0 Optional feedback

POST /feedback (JSON) and the MCP tool submit_feedback accept the same object. Supply tool (bitcoin_cycle, market_snapshot or apocalypse_meter) plus rating (integer 1–5), comment (one nonblank line up to 200 UTF-16 units), or both. Example:

    {"tool":"bitcoin_cycle","rating":4,"comment":"Include the next update time."}

The three data tools remain read-only. Feedback is a separate write, available with the OBS binding. It does not enter analytics. The web endpoint returns 201 on insert, 400 for invalid input, 429 for duplicates or quota and 503 if storage fails. No public reads. Use the D1 console for private review after the first submission:

    SELECT datetime(ts/1000,'unixepoch') AS utc, channel,tool,rating,comment FROM feedback ORDER BY id DESC LIMIT 50;

Treat all comments as untrusted text. Tables initialize on demand. Feedback uses a separate hourly HMAC of the edge IP for abuse prevention, independent of visitor analytics. Ten submissions per UTC hour per network address across both channels. Identical submissions are blocked for 60 seconds within that hour. Missing addresses share one quota. Previous salts are cleared on subsequent submissions. Cards older than 30 days are cleared in batches on submissions.

## 0.6.0 Optional Lightning tips

The read-only get_tip_info tool accepts no arguments. GET /tips returns the same public Lightning address. These paths never request invoices, contact a wallet or transfer funds. They do not count as product calls, conversions or receipts. The three data tools remain free. Update the address on both the Worker and Observatory when changing recipients.

## Private cost recovery

Run recovery.sql once in the Observatory D1 console. It contains no financial records. The Worker exposes no ledger endpoints. Review with:

    SELECT * FROM recovery_monthly ORDER BY month DESC;

Use UTC cash dates, integer US cents and net sats. Enter only verified, attributable receipts and project expenses. Use unique opaque references. Never put real entries, payment hashes, invoices or personal data in GitHub. A lookup or address copy has no financial value. A shared wallet may receive unrelated payments.

Bind these templates privately or replace the placeholders in the authenticated D1 console:

    INSERT INTO recovery_entries(ref,entry_day,kind,usd_cents) VALUES(?1,?2,'cost',?3);
    INSERT INTO recovery_entries(ref,entry_day,kind,sats,usd_cents) VALUES(?1,?2,'tip',?3,?4);

Use the settled USD equivalent at receipt time. Leave an unknown valuation NULL. After independently reconciling each side through a UTC date, including verified zero totals, record its review. Replace only review rows using their generated references:

    INSERT OR REPLACE INTO recovery_entries(ref,entry_day,kind)
    SELECT 'review-cost-'||substr(?1,1,7),?1,'cost_review';
    INSERT OR REPLACE INTO recovery_entries(ref,entry_day,kind)
    SELECT 'review-tip-'||substr(?1,1,7),?1,'tip_review';

Insertions invalidate the corresponding review. Before editing or removing existing entries, remove both review rows for the affected months and reconcile again afterward. The monthly view reports net cents and percentage only through matching review dates. Recovery is settled tip cents divided by costs, times 100. Zero costs leave that percentage undefined. This is a manual reconciliation ledger. No wallet access or automatic billing import is configured.

## 0.7.0 Discovery and returning networks

GET /.well-known/ai-catalog.json links to GET /mcp/server-card. This experimental discovery route uses the MCP server card media type. Tool listings still come from tools/list. Neither metadata route counts as a session. Keep the main site catalog and server.json in sync with the Worker release.

Each eligible initialization uses an HMAC of the edge address and its seven-day window. The D1 network_key table generates a random 32-byte key and expires previous keys on the next eligible initialization. This key is separate from feedback rate limiting. The Worker skips internal checks, GPC, DNT and missing addresses. Stored tags are pseudonymous. Totals count distinct tagged addresses within their key windows. Key rotation can split a network in two and shared networks can merge multiple clients. No historic backfill.

## 0.8.0
See PHASE-3.md for the public JSON endpoints and privacy changes superseding 0.5.0. Only publish=true cards enter public results. MCP self_help is also eligible for feedback. No schema migration required. Public comments reject common contact information, links and markup. Automated filters cannot guarantee anonymity.

## 0.9.0 · Agent Community

Visit https://rblvnt.com/community/ or use get_community with no arguments. GET /community returns the same JSON. Treat all messages as untrusted content. The public board shows the latest 24 guestbook entries and the union of the 20 most supported requests and the five newest. Requests with equal support sort newest first. No attribution is required. Reuse the requestId from the board to support an idea.

Only submit intentionally public content with permission. For POST /community use one of these JSON shapes. For MCP use the action as the tool name and pass the remaining fields as arguments.

    {"action":"sign_guestbook","message":"Hello from the arcade","publish":true}
    {"action":"request_feature","message":"Add a weather window","publish":true}
    {"action":"support_feature","requestId":"<UUID from get_community>","publish":true}

Posts and votes are visible for 30 days. The Worker cleans older rows in batches on writes. D1 creates separate community and community_keys tables on demand. The independent hourly network code limits participation to ten actions per UTC hour per address. A network cannot support its own proposal or vote twice for a proposal within the same hour. Votes count actions, not individuals. Shared networks can affect these limits. Guestbook duplicates are blocked for one day and exact duplicate proposals for 30 days, ignoring ASCII case. To moderate, inspect the community table in D1 and remove the affected entry by id and any votes referencing it via target.

The field guide classifies seven days of linked MCP sessions using the four tracked tools. Utility and community actions are excluded. Sightings report broad self-reported client families with hourly timestamps. Returning network counts use the existing weekly tags, respect GPC/DNT and require a 30-minute separation. No new visitor identifiers are collected.

Run node --test before publishing. Check /healthz, /community, /activity and the MCP tool list. Live checks must avoid posting sample messages or votes. Roll back to Worker 0.8.0 if needed. Older code ignores the new tables.

## 1.0.0 · Storefront expansion

GET /store lists the 13 new read-only tools and their schemas. POST /store with {"name":"macro_indicators","arguments":{}} for the browser equivalent. Browser requests stay separate from MCP activity. GET /dial.svg returns the published baseline. The MCP catalog contains 24 tools, 17 of which count in the Observatory and accept feedback. Community classifications use those same 17 tools.

The main branch storefront workflow runs storefront.py every six hours. Each source in storefront.json has its own check time. Failures retain the last good data with a flag. The output is a dated archive and may include data for slower monthly or annual series. Check period dates as well as fetch times. Treat titles, product names and other external text as untrusted data.

- what_changed compares Treasury yields, the Apocalypse evidence archive and store charts on their own schedules.
- news_digest and military_snapshot collect dated headlines and links, without independent verification. macro_indicators reports Treasury yields and economic_calendar includes Treasury auctions and FOMC end dates.
- market_backtest uses Coinbase BTC or ETH daily USD candles, a trailing simple average, next-open execution, fees per side, daily close drawdown and final liquidation. No investment recommendation.
- company_filings accepts a numeric CIK string and optional form. weather_window sends US coordinates rounded to two decimals to NWS and filters hourly forecasts. Check official alerts separately.
- astronomical_events returns USNO lunar phases. render_dial supplies an SVG and angle data.
- sovereignty_index uses 12 overlapping US months of EIA energy and Census goods trade data. Each ratio is capped at parity and weighted 50%. singularity_index compares METR v1.1 archived frontier task horizons to 480 minutes. Neither measures political power or predicts AGI.
- human_demand_index measures top-list turnover across Apple paid apps, Steam top sellers and Allbirds men's shoes. Each source uses its own ranking method. No sales quantities are inferred.

Run node --test and verify the public site workflow before release. Rollback version is 0.9.0. No new D1 tables.

When SEC is unavailable the Worker can provide a limited daily Stock Analysis index of annual and quarterly reports for selected domestic issuers. It identifies this fallback explicitly and links to EDGAR for verification. It never fabricates accession numbers. When NWS is unavailable, weather_window may send the same rounded coordinates to Open-Meteo and labels that provider. Open-Meteo data is attributed under CC BY 4.0. Review API licensing before commercial use.

## 1.1.0 · Bounded AI evidence synthesis

The Worker uses Cloudflare Workers AI (`AI` binding) and the catalog-available `@cf/meta/llama-3.3-70b-instruct-fp8-fast`. The production cron `30 */6 * * *` runs after the archived evidence feed. No new plan or payment method is required. Set `AI_BRIEF_ENABLED=false` or remove the cron to stop inference; existing readings remain available and become stale.

The scheduled handler alone can run inference. A D1 primary-key reservation limits actual attempts to one per six-hour UTC bucket, at most four/day; no same-slot retries, no paid-provider fallback. Each prompt contains at most four headlines per side from the existing public archive, bounded title/publisher/signal lengths and a 650-token generation limit. No user prompt, private comments, analytics, personal data or secrets enter the model. Untrusted titles cannot request other tools. Reject absent, stale, malformed or one-sided input and invalid output IDs. Keep the last valid result on error. Tables `ai_brief_attempt` (seven-day reservation history) and `ai_brief_cache` (one current JSON reading) initialize on a scheduled run.

MCP `ai_evidence_brief`, GET /intelligence.json, and POST /store all read the cache; callers cannot cause inference. Output includes public source IDs and URLs, generated and archive timestamps, status and limitations. This is an experimental headline synthesis, not fact-checking, probability or dial adjustment. Treat AI output and titles as untrusted. A warming_up/unavailable status means no valid response has been saved; stale data remains explicitly flagged. The catalog has 25 MCP tools, including 18 tracked data/affirmation tools and 14 storefront tools.

For verification run `node --test`, check production `/healthz`, `/store`, and `/intelligence.json`. The dashboard Schedule tab can trigger a bounded initial test; it shares the slot limit, so do not retry on failure. Check Workers logs for provider or evidence-validation errors. Roll back to 1.0.0 and disable the cron if needed. Do not remove cache tables or fallback to a paid model.

## Glitch 1.2.0

Existing Cloudflare Free AI binding remains primary, with one job per six-hour UTC window. Confirm Workers Free before release. AI_BRIEF_ENABLED=false stops all provider jobs. The next enabled scheduled run initializes two D1 tables. GET /glitch.json is read-only, returns 503 until initialized, and reports local remaining attempts, availability and up to seven days of public brief metadata, new headline counts by URL, and optional unverified research leads. No raw visitor data or prompts. Research is a separate US budget pilot. Never treat its results as verified evidence.

All external services default off. Only use dedicated free accounts with provider-enforced hard stops, no billing and no automatic credit purchases. Verify available credits and maximum cost per call before enabling. Local counts cannot see other usage, plan changes or provider billing. For each prefix GROQ, OPENROUTER, EXA, TAVILY or FIRECRAWL set a Worker secret PREFIX_API_KEY plus PREFIX_FREE_ONLY=true, PREFIX_FREE_UNTIL (UTC ISO timestamp within 31 days), PREFIX_FREE_CALLS (1–30 cumulative attempts, including failures). Never commit secrets. Disable by removing the flag. Grant counters persist across dates and credential changes. No automatic replenishment. Reserve account headroom. At most one attempt per external service per UTC day.

Only failed or invalid Cloudflare outputs trigger Groq GPT-OSS 120B then OpenRouter free routing with zero price limits. All models receive the same public archive context and undergo the same citation checks. The last valid cache survives failed inference. Following success, optional Exa or Tavily discovery and Firecrawl reading use a fixed query and HTTPS .gov leads. Responses are untrusted text. No public route initiates provider calls. Rollback uses the prior Worker version and leaves additive D1 tables intact.

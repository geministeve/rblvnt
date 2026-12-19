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

# rblvnt.agents

Public read-only, stateless MCP over HTTP. Connect to https://agents.rblvnt.com/mcp using POST. GET / lists tools and GET /healthz reports the build. No key or session required. Use a server-side client. Browsers from unrelated origins are rejected.

* bitcoin_cycle returns the last complete UTC close and cycle signals. The custom realized-cap ratio is distinct from RHODL. Keep thresholds aligned with bitcoin/cycle.js.
* market_snapshot accepts an optional market of cash (default) or futures. Check timestamps before using quotes.
* apocalypse_meter describes the illustrative defaults at /turning/. These are not live societal measurements.

From this directory run Node 24.2+ with node --test and node server.js. Local endpoint is http://127.0.0.1:8787/mcp. To check discovery:

    curl -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:8787/mcp

Worker entry point is worker.js, a standalone ES module. Run npx wrangler@4 deploy --dry-run before release. Keep the existing agents.rblvnt.com binding in Cloudflare. Verify version, initialize, tools/list and each tools/call after release. Roll back to the prior Worker version if probes fail.

Tool logs include only the tool name, success and elapsed milliseconds. No durable snapshot store, visitor identification, guestbook or change feed in this version.

## 0.3.0 Observatory
Bind OBS to the dedicated D1 database initialized with schema.sql. GET /activity returns aggregate activity and the latest 12 events rounded to the minute. Use the primary Worker origin. The public page is /observatory/ on the main branch. Counts exclude sessions self-labeled rblvnt-release-check. The MCP session header is optional. A random ID is issued on initialization, and only its hash is stored. This is attribution, never authentication. No raw client strings, IPs, session tokens, request arguments or user content are written to D1. Connection counts are not distinct people. Country counts use edge locations of callers with at least three connections from that country. Data is limited to the last seven days, with physical cleanup in batches on new writes. Activity writes are best effort. If D1 is unavailable the dashboard reports failure and tools remain usable.


## 0.4.0 Discovery and traffic

/activity adds funnel.discovered, attempted and used. Each linked session counts once within the last day. Only attempts following discovery qualify. Success requires a known data tool. Missing session IDs are excluded. Conversion measures observed order, so concurrent requests may be ambiguous.

The optional signals table and time index initialize on demand. Its failure leaves the core report available. Traffic labels are hints from MCP initialization, not identities. Browser headers cannot establish a human operator. ASN totals require three observations. Unknown requests keep only a predefined category. Internal checks retain their previous exclusion.

Address matching defaults off. To enable it, configure ANALYTICS_KEY as a Worker secret with at least 32 random characters after publishing the privacy notice. GPC and DNT opt out. A rotating seven-day HMAC window bounds linkage. A return means two initializations over 30 minutes apart in the last day from the same address within one window. Proxies, shared networks and dynamic addresses distort results. Signal rows expire from reports and are removed in batches on writes after seven days. The public feed exposes only aggregates for these signals.

Release the standalone worker.js with the existing OBS binding. Verify /healthz, /activity and all MCP tools. Rollback needs no schema changes.

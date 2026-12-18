# rblvnt.agents

Public read-only, stateless MCP over HTTP. Connect to https://agents.rblvnt.com/mcp using POST. GET / lists tools and GET /healthz reports the build. No key or session required. Use a server-side client. Browsers from unrelated origins are rejected.

* bitcoin_cycle returns the last complete UTC close and cycle signals. The custom realized-cap ratio is distinct from RHODL. Keep thresholds aligned with bitcoin/cycle.js.
* market_snapshot accepts an optional market of cash (default) or futures. Check timestamps before using quotes.
* apocalypse_meter describes the illustrative defaults at /turning/. These are not live societal measurements.

From this directory run Node 24.2+ with node --test and node server.js. Local endpoint is http://127.0.0.1:8787/mcp. To check discovery:

    curl -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' http://127.0.0.1:8787/mcp

Worker entry point is worker.js, a standalone ES module. Run npx wrangler@4 deploy --dry-run before release. Keep the existing agents.rblvnt.com binding in Cloudflare. Verify version, initialize, tools/list and each tools/call after release. Roll back to the prior Worker version if probes fail.

Tool logs include only the tool name, success and elapsed milliseconds. No durable snapshot store, visitor identification, guestbook or change feed in this version.

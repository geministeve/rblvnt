# rblvnt.agents

Standalone service for rblvnt.com. This first phase has one operational probe and no MCP transport, discovery documents, tools, storage or credentials. The name is a service identifier. No DNS changes are required for local use.

## Cloudflare Workers

Production entry point is worker.js. The Node and container adapters are optional local runners. Use the rblvnt.agents directory as the deployment root and the rblvnt.agents branch for staging. Run `node --test` and `npx wrangler@4 deploy --dry-run` before deploying. With an authenticated account, `npx wrangler@4 deploy` publishes the health probe to workers.dev. Verify GET /healthz returns 200 and POST /mcp returns 404 there. No custom route is configured.

After confirming an active Cloudflare zone and checking existing DNS records, bind only agents.rblvnt.com as a custom domain in Wrangler using `"routes": [{"pattern":"agents.rblvnt.com","custom_domain":true}]` and set workers_dev to false. Leave GitHub Pages and the apex and www records alone. Do not change nameservers without reviewing the zone. D1 is deferred until persistence is needed. Never put account tokens in the repo.

## Run locally

From this directory with Node 24.2+ use `node --test`, then `node server.js`. No install step is required. Check `http://127.0.0.1:8787/healthz` with GET or HEAD. Set HOST and PORT to override the loopback defaults. Ctrl+C drains connections for up to ten seconds.

## Container

Build from this directory with `docker build -t rblvnt.agents .` and run with `docker run --rm -p 127.0.0.1:8787:8787 rblvnt.agents`. The container listens on all interfaces internally. Keep the host port private until a deployment target and access controls are chosen. Deploy separately from the static site. Logs contain request IDs, route classifications, times and status codes. They omit raw URLs, headers and bodies.

## Next phase

Pass the exported identity to the MCP SDK, call registerTools from tools.js on each new MCP server and mount the transport in the Worker fetch handler before the fallback. Update the negative route tests as routes go live. Include new modules and locked dependencies in the container. Before exposing MCP configure TLS, host and origin validation, request size limits and rate limits. Keep any future guestbook writes separate from read-only utilities.

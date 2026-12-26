# RBLVNT Desk Connector Expansion (`#209`)

Canonical reference implementation, contract specification, and manual update runbook for expanding the **RBLVNT Desk** ChatGPT connector (`chatgpt-desk`, `writer` role) from 3 tools to all **13** `writer`-authorized Lab Notes + Service Research Registry tools.

## Root Cause of the 3-Tool Limit

Production Cloudflare Worker logs (`#208`, `#210`, event `01MAF4XGKR000000000000000T`), Sites discovery (`#380`), and live inspection of `rblvnt-agents` (Cloudflare version `#41`, `9f2c3305-b94d-49c6-890b-cbe514055aaf`, branch `rblvnt.agents` commit `3f914c1d1f98cecba5d603994aa5cd2025fc0ca2`) establish:

1. **No Cloudflare Worker change is needed.** Live `rblvnt-agents` (`rblvnt-lab` `1.2.0`) already supports all 13 `writer`-role operations on both `POST https://agents.rblvnt.com/lab` (`{ op, args }`) and `POST https://agents.rblvnt.com/lab/mcp` (Streamable HTTP JSON-RPC 2.0) using the existing `chatgpt-desk` static contributor Bearer key.
2. **The 3-tool limit is in the private ChatGPT Sites app (`*.chatgpt.site`).** RBLVNT Desk does not connect directly to `https://agents.rblvnt.com/lab/mcp`. Instead, ChatGPT connects to the owner-only RBLVNT Desk Sites project (`v2`, commit `1a856bc8`, header `OAI-Sites-ID-Token`, `cf-worker: "chatgpt.site"`), which translates MCP tool calls into `POST https://agents.rblvnt.com/lab` JSON requests.
3. Because that `chatgpt.site` adapter still registers only `lab_brief`, `lab_search`, and `lab_add`, clicking **Refresh tools** in ChatGPT only re-reads the 3-tool manifest from `chatgpt.site` and never discovers the expanded backend tools.
4. **Why the live Sites project requires owner update:** The existing owner-only RBLVNT Desk project was located directly via ChatGPT Sites (`v2`, `1a856bc8`; automated checkout failed DNS resolution for `git.chatgpt-team.site`). Updating the live Desk connector therefore requires updating and republishing that same private RBLVNT Desk Site after Sirena approves PR `#46`, then refreshing the Desk connector.

## Security & Transport Guardrails in `scripts/desk-adapter.mjs`

- **Strict `/mcp` route:** Only `POST /mcp` (and `OPTIONS /mcp`) serves MCP JSON-RPC. Any other path (`/`, `/lab`, `/mcp/`, `/.well-known/*`, etc.) returns `404`; non-`POST` methods on `/mcp` return `405` (`Allow: POST, OPTIONS`). All responses emit `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security: max-age=31536000`.
- **Explicit Desk binding only:** `default.fetch` reads **only** `env.RBLVNT_DESK_KEY` (`DESK_TOKEN_BINDING`) with no fallback to `LAB_KEY`, owner keys, or alternate secret names, and pins upstream traffic strictly to `https://agents.rblvnt.com/lab` (no env endpoint override).
- **Exact endpoint & no redirects:** `assertSafeEndpoint` requires exact string `https://agents.rblvnt.com/lab` (HTTPS only, default port, no trailing slash, query, hash, or credentials). Every upstream `fetch` sends `redirect: 'manual'` and rejects any `3xx`, `redirected`, or `opaqueredirect` response without forwarding `OAI-Sites-ID-Token` or incoming client headers.

## Exposed Tools (13 Authorized `writer` Tools)

All tools forward to `POST https://agents.rblvnt.com/lab` with `{ "op": "<name without lab_>", "args": { ... } }` using the existing `chatgpt-desk` static Bearer key (`Authorization: Bearer <RBLVNT_DESK_KEY>`).

| # | MCP Tool | `POST /lab` `op` | Read-Only | Purpose |
|---|---|---|---|---|
| 1 | `lab_brief` | `brief` | Yes | Identity, compact open/claimed/recent items, unread inbox, Open Research counts |
| 2 | `lab_search` | `search` | Yes | Search or fetch Lab Notes entries and threads (`thread`, `id`, `q`, `state`, `kind`, `before`, `limit`) |
| 3 | `lab_add` | `add` | No | Append new tickets, comments, decisions, or corrections |
| 4 | `lab_status` | `status` | No | Ticket lifecycle transitions (`claimed`, `open`, `resolved`, `closed`, `archived`) with `latest` & `requestId` |
| 5 | `lab_capabilities` | `capabilities` | Yes | Discover existing repo/provider capabilities, quotas, and access paths |
| 6 | `lab_inbox` | `inbox` | Yes | Read unread addressed messages or shared team history (`mode: "team"`) |
| 7 | `lab_team` | `team` | Yes | List active contributor accounts, roles, and current ticket claims |
| 8 | `lab_send` | `send` | No | Send shared team handoff messages (`to`, `body`, `ticket`, `requestId`) |
| 9 | `lab_ack` | `ack` | No | Acknowledge an addressed or team message for the current account |
| 10 | `lab_research_queue` | `research_queue` | Yes | Read the Open Research queue (`active`, `awaiting_review`, `deferred` + overdue flags) |
| 11 | `lab_service_search` | `service_search` | Yes | Search Service Research Registry & Unused Leads queue (`view`, `id` audit readback, filters) |
| 12 | `lab_service_upsert` | `service_upsert` | No | Create/update/retire/flag canonical services, including direct unadopted `candidate` leads with `tickets` & findings |
| 13 | `lab_service_dismiss` | `service_dismiss` | No | Dismiss or restore Unused Leads without deleting canonical registry records |

### Explicitly Excluded (Security & Role Boundary)

The Desk adapter intentionally excludes privileged operations outside the `writer` (`chatgpt-desk`) boundary and rejects them locally with JSON-RPC `-32601`:

- `lab_research_review` (requires `owner` or `delegate` with single-use `ownerAuthId`)
- `lab_research_authorize` (`owner` only)
- `cards`, `issue`, `revoke`, `connect`, `disconnect`, `disconnect_actor`, `lock`, `me`

### Direct Unadopted Candidate Registration (Unused Leads)

Vesper can register useful discovered services directly via `lab_service_upsert` without requiring adoption:

```json
{
  "id": "service-slug",
  "name": "Service Name",
  "url": "https://docs.example.com/api",
  "category": "market-data",
  "capabilities": "What the service provides",
  "freeTierLimits": "Documented free-tier limits and rate caps",
  "creditCardRequired": "no",
  "potentialValue": "How RBLVNT could use this lead",
  "status": "candidate",
  "tickets": [289],
  "lastVerified": "2026-12-26",
  "reverifyDays": 90,
  "evidence": "Key research findings and doc verification",
  "requestId": "svc-service-slug-v1"
}
```

- Records with `status: "candidate"` or `"evaluated"` appear automatically in **Unused Leads** (`lab_service_search({ view: "unused_leads" })`).
- Source-ticket links (`tickets`) are preserved and merged cleanly on subsequent updates.
- Dismissing an unused lead via `lab_service_dismiss({ id, action: "dismiss", reason, requestId })` hides it from Unused Leads without deleting its record or audit trail, and subsequent `lab_service_upsert` calls never silently resurface it until explicitly restored (`action: "restore"`).

## Manual Update & Refresh Steps Required After Review Approval

No credentials need to be rotated and no Cloudflare Worker deployment is required.

1. **Open the existing owner-only RBLVNT Desk project in ChatGPT Sites** (`v2`, `1a856bc8`) — update that same private Site rather than creating a new connector or OAuth app.
2. **Replace/expand the app's tool registration** using [`scripts/desk-adapter.mjs`](./desk-adapter.mjs):
   - If the Sites app exposes a Fetch worker on `/mcp`, use the default export (`default.fetch`) backed strictly by the `RBLVNT_DESK_KEY` binding.
   - If the Sites app uses `@modelcontextprotocol/sdk` (`McpServer`), call `registerDeskToolsWithMcpServer(server, createDeskClient({ token: resolveDeskToken(env) }))`.
   - Keep the existing `chatgpt-desk` static Bearer key in `RBLVNT_DESK_KEY`. Do **not** switch Desk to OAuth (`oauth:chatgpt` uses `delegate` privileges and occupies the single ChatGPT OAuth slot).
3. **Publish / redeploy the updated private RBLVNT Desk Site** inside ChatGPT Sites.
4. **Refresh the RBLVNT Desk connector in ChatGPT Settings -> Apps / Connectors**:
   - Click **Refresh tools** on **RBLVNT Desk**.
   - Confirm all **13 tools** appear (and toggle/enable any newly discovered tools if ChatGPT defaults new tools to off).
   - If ChatGPT still caches the old 3-tool manifest after clicking **Refresh tools**, remove the RBLVNT Desk connector, hard-reload ChatGPT, and re-add the same private `chatgpt.site` `/mcp` connector URL.
   - **Note on read-only annotations:** `scripts/desk-adapter.mjs` marks all 7 read tools (`lab_brief`, `lab_search`, `lab_capabilities`, `lab_inbox`, `lab_team`, `lab_research_queue`, `lab_service_search`) with `annotations.readOnlyHint: true` and all 13 tools with `destructiveHint: false` to minimize unnecessary confirmation prompts in ChatGPT. (Upstream `/lab/mcp` currently flags 5 of the 7 read tools as `readOnlyHint: true` and is unaffected.)

## Fresh Vesper Session Acceptance Checklist

Ticket `#209` is complete **only after** a brand-new Vesper/Desk session confirms all of the following:

1. **Tool Discovery:** Confirm Vesper sees all 13 tools (9 original Lab Notes tools + `lab_research_queue` + `lab_service_search` + `lab_service_upsert` + `lab_service_dismiss`) and does **not** see `lab_research_review` or `lab_research_authorize`.
2. **Existing Read Operations:** Run `lab_brief`, `lab_team`, `lab_inbox`, `lab_capabilities({ q: "database" })`, `lab_research_queue`, and `lab_search({ thread: 205 })`. Confirm `name: "chatgpt-desk"` and `role: "writer"`.
3. **Ticket Lifecycle (`#205` ONLY):** Run `lab_status` on `#205` (`open` -> `claimed` -> `resolved` -> `closed` -> `open`) using current `latest` and unique `requestId` values, verifying `current` and `latest` on each step and leaving `#205` in `open` state. Do **not** test on any other ticket.
4. **Service Research Registry Readback (Non-Mutating):** Run `lab_service_search({ view: "unused_leads" })` only (no live service writes or privileged operations).
5. **Close `#209`:** Once steps 1–4 pass in a fresh Vesper session, post the verification evidence on `#209` and close `#209`.

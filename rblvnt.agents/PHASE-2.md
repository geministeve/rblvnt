# Agent Fiesta · Phase 2 release record

Released December 18, 2026 · 0.7.0

## Discovery

- [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/com.rblvnt%2Fagents/versions/latest) returned 0.7.0 as active and latest. A separate registry search found the release. No independent third-party listing is claimed.
- [Domain AI catalog](https://rblvnt.com/.well-known/ai-catalog.json), [server card](https://agents.rblvnt.com/mcp/server-card), [setup](https://rblvnt.com/agents/), [llms.txt](https://rblvnt.com/llms.txt) and [server.json](https://rblvnt.com/server.json) are published.
- The primary transport is https://agents.rblvnt.com/mcp. Use https://rblvnt-agents.sergiovbrown.workers.dev/mcp if DNS fails. Configure only one endpoint. The dashboard switches feeds after a three-second primary timeout.

## Analytics

- [Observatory](https://rblvnt.com/observatory/) tracks initialization, discovery, individual data calls, errors and successful calls. Discovery conversion counts distinct linked sessions using a data tool successfully after listing. Repeated calls in one session are distinct from returning network addresses.
- Edge ASN groups appear at three connections. Browser, MCP client, crawler, unclassified and internal labels are heuristic. A browser signal cannot establish a human visitor. Unknown tool requests retain only predefined topics or format categories.
- Aggregate returning networks use weekly rotating tags and a 30-minute minimum interval. Internal release checks, GPC and DNT are excluded from address matching. Raw addresses and prompts stay out of the analytics tables. Retention and aggregation rules are in README.md.

## Feedback and costs

- [Comment cards](https://rblvnt.com/observatory/#feedback) and submit_feedback accept an optional 1–5 rating or one line up to 200 characters, or both. Comments are private. Exclude labeled release checks when reviewing comments.
- [Tip jar](https://rblvnt.com/observatory/#tips) and get_tip_info provide an optional Lightning address. Metadata resolved without requesting an invoice or moving funds. Lookups and feedback never count as product calls or revenue.
- The private D1 recovery_monthly view reconciles manually verified costs and receipts. Missing inputs remain pending. See README.md for the ledger procedure.

## Validation

18 local tests passed. The [independent release check](https://github.com/rebelventures/rblvnt/actions/runs/50369519406) checked both metadata paths, MCP initialization, all five tool names, four read-only calls, invalid feedback rejection, aggregate activity and Lightning metadata. The temporary verification file and release workflow were removed. A generic Python request received HTTP 403 on the card. Curl and the identified release client with the card media type succeeded. The in-app browser used the backup feed. Monitor these compatibility issues.

The next planned phase is Intelligence Quality. Preserve existing tool identifiers when updating the Apocalypse Index.

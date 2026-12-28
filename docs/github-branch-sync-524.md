# #524 Steve Independent Stale PR Update & Fast-Forward Fork Sync

> **Status:** $0 implementation & isolated test verification ready for Sirena review. `#420` activation hold intact. Zero live grants, permission expansions, force pushes, or production changes.

---

## 1. Supported $0 Mechanism (`scripts/github-branch-sync.mjs`)

Uses official, non-force GitHub REST API operations strictly under Steve's own `geministeve` identity (no shared maintainer sessions, no force pushes, no rebases, no Ruleset bypasses):

1. **Fast-Forward-Only Fork Base Sync (`syncForkBranchFastForward`):**
   - Strictly limited to `geministeve/rblvnt` branches `main` and `rblvnt.agents` against `rebelventures/rblvnt`.
   - Verifies `GET /user` === `geministeve`, checks optional expected upstream/fork SHAs, compares `upstream...geministeve:fork`, and **fails closed (`FORK_DIVERGED`)** if `ahead_by > 0` or `diverged`.
   - Calls `POST /repos/geministeve/rblvnt/merge-upstream` (`{ branch }`) only when strictly fast-forwardable (`ahead_by === 0 && behind_by > 0`), then re-reads fork ref to verify exact SHA equality with upstream.
2. **Stale PR Branch Update (`updateStalePullRequestBranch`):**
   - Strictly limited to open `geministeve`-authored PRs on `geministeve/rblvnt` targeting `rebelventures/rblvnt:main` or `rblvnt.agents`.
   - Verifies `GET /user` === `geministeve`, exact `expectedHeadSha` (`EXPECTED_HEAD_MISMATCH`), live upstream base SHA, zero merge conflicts (`PR_MERGE_CONFLICT`), and live `#129` zero-bypass Rulesets (`30636137` / `30636166`).
   - Captures exact pre-update PR file blob SHAs, calls `PUT /repos/rebelventures/rblvnt/pulls/{prNumber}/update-branch` with `{ expected_head_sha }`, then fails closed unless:
     - New head is a genuine **2-parent merge commit** `[expectedHeadSha, upstreamBaseSha]` (`INVALID_MERGE_COMMIT` on rebase/force push).
     - All reviewed PR files retain **100% identical blob SHAs** (`REVIEWED_FILES_CHANGED` on any unexpected change).
     - Zero-bypass `#129` Rulesets remain active (`RULESET_BYPASS_DETECTED` / `UNPROTECTED_BRANCH`).
     - Fresh required CI check (`main-tests` / `worker-tests`) on the new head SHA passes (`CI_NOT_GREEN`).
     - Independent exact-head approval status is verified separately (excludes self-approval by `geministeve` and stale approvals on `expectedHeadSha`; reports `requiresIndependentReapproval: true` until an independent reviewer approves the new merge head).

---

## 2. Isolated Verification (`scripts/github-branch-sync.test.mjs`)

Auto-executed by `main-tests` CI with isolated loopback mocks (zero live network calls, zero secrets):
- Fast-forward sync of `main` & `rblvnt.agents` + zero-write no-op when already identical.
- Fail-closed rejection of diverged forks (`FORK_DIVERGED`), shared/non-Steve identity (`IDENTITY_MISMATCH`), disallowed branches (`data`), mismatched expected SHAs, and insecure non-loopback URLs.
- Stale PR merge update preserving 2/2 reviewed blobs, 2-parent merge ancestry, active zero-bypass MR01 Rulesets, fresh `main-tests`, stale-approval detection + self-approval exclusion, and independent exact-head approval verification.
- Fail-closed rejection of wrong `expectedHeadSha`, merge conflicts, non-Steve PRs, Ruleset bypasses, post-update file mutations, single-parent rebases, and failed fresh CI.

---

## 3. Exact Remaining Live Blocker in Steve's Environment

Steve cannot execute these two calls live against `api.github.com` until the local `rblvnt-github` MCP plugin exposes them:

- **Exact Missing Capability:** The local `rblvnt-github` MCP server exposes 13 tools (`add_issue_comment`, `create_branch`, `create_pull_request`, `get_commit`, `get_file_contents`, `get_me`, `list_branches`, `list_commits`, `list_pull_requests`, `pull_request_read`, `push_files`, `search_code`, `search_pull_requests`) and does **not** expose `POST /repos/geministeve/rblvnt/merge-upstream` or `PUT /repos/rebelventures/rblvnt/pulls/{n}/update-branch`. Steve's sandbox host also has no `git`/`gh` CLI and no direct GitHub token/network access.
- **Owner:** Local host / MCP plugin administrator (**Sergio** or **Sirena** with local access to `rblvnt-github` MCP configuration).
- **Minimum $0 Action (Zero Permission Expansion):** Add two strictly scoped tools to the local `rblvnt-github` MCP server wrapping `syncForkBranchFastForward` and `updateStalePullRequestBranch` using `geministeve`'s **existing** fork token (`Contents: R/W` + `Pull Requests: R/W` on `geministeve/rblvnt`; zero upstream push access, zero force-push capability, zero `.github/workflows/` access):
  1. `sync_fork_branch` (`branch` in `main | rblvnt.agents`, optional expected SHAs)
  2. `update_pr_branch` (`prNumber`, mandatory `expectedHeadSha`, optional `expectedBaseSha`)
- **Post-Enablement Proof:** Once exposed, Steve can execute a live non-production fixture PR update and fork sync under `geministeve` with zero shared sessions and zero owner relays.

# #524 Steve Independent Stale PR Update & Fast-Forward Fork Sync

> **Status:** $0 implementation & isolated test verification updated per `#527`/`#528` (handoffs `#64` & `#65`). `#420` activation hold intact. Zero live grants, permission expansions, force pushes, or production changes.

---

## 1. Supported $0 Mechanism (`scripts/github-branch-sync.mjs`)

Uses official, non-force GitHub REST API operations strictly under Steve's own `geministeve` identity (no shared maintainer sessions, no force pushes, no rebases, no Ruleset bypasses):

1. **Fast-Forward-Only Fork Base Sync (`syncForkBranchFastForward`):**
   - Strictly limited to `geministeve/rblvnt` branches `main` and `rblvnt.agents` against `rebelventures/rblvnt`.
   - Verifies `GET /user === geministeve`, checks optional expected upstream/fork SHAs, compares `upstream...geministeve:fork`, and **fails closed (`FORK_DIVERGED`)** if `ahead_by > 0` or `diverged`.
   - Calls `POST /repos/geministeve/rblvnt/merge-upstream` (`{ branch }`) only when strictly fast-forwardable (`ahead_by === 0 && behind_by > 0`), then re-reads fork ref to verify exact SHA equality with upstream.
2. **Stale PR Branch Update (`updateStalePullRequestBranch`) + Resumable Read-Only Verifier (`verifyUpdatedPullRequestBranch`):**
   - Strictly limited to open `geministeve`-authored PRs on `geministeve/rblvnt` targeting `rebelventures/rblvnt:main` or `rblvnt.agents`.
   - Verifies `GET /user === geministeve`, exact `expectedHeadSha` (`EXPECTED_HEAD_MISMATCH`), live upstream base SHA, active `#129` zero-bypass Rulesets (`30636137` / `30636166`), and **strict `pr.mergeable === true`** before any write (`mergeable === false` → `PR_MERGE_CONFLICT`; `mergeable === null`/unknown → `PR_MERGEABILITY_PENDING`, zero `PUT` sent).
   - Captures pre-update reviewed file blob SHAs and sends **at most ONE** `PUT /repos/rebelventures/rblvnt/pulls/{prNumber}/update-branch` with `{ expected_head_sha }`.
   - Runs bounded read-only verification (`verifyUpdatedPullRequestBranch`, strictly zero writes):
     - **Delayed head after HTTP `202`:** bounded read-only polling (`maxHeadPolls <= 10`). If still on `previousHeadSha`, returns resumable pending state (`ok: false, pending: true, status: 'update_pending', reasonCode: 'HEAD_UPDATE_PENDING', resumeContext`) without re-sending `PUT`.
     - **Merge commit & file parity:** requires genuine **2-parent merge commit** `[previousHeadSha, expectedBaseSha]` (`INVALID_MERGE_COMMIT` on rebase/force push) and **100% reviewed-file blob SHA parity** (`REVIEWED_FILES_CHANGED` on any unexpected change).
     - **CI pending vs. failed distinction:** bounded read-only polling (`maxCiPolls <= 10`). Queued/in-progress/missing check runs return resumable pending state (`ok: false, pending: true, status: 'ci_pending', reasonCode: 'CI_PENDING', ciState: 'pending', resumeContext`); completed non-success checks fail closed immediately (`CI_FAILED`, `ciState: 'failed'`).
     - **Already-current retries (`behind_by === 0`):** perform zero writes and **still** verify file parity (when expected files supplied), 2-parent merge (when `previousHeadSha` supplied), zero-bypass Rulesets, CI (`ci_pending` vs `CI_FAILED` vs `passed`), and independent exact-head approval state (excluding self-approval and stale approvals).

---

## 2. Isolated Verification (`scripts/github-branch-sync.test.mjs`)

Auto-executed by `main-tests` CI with isolated loopback mocks (zero live network calls, zero secrets):
- Fast-forward sync of `main` & `rblvnt.agents` + zero-write no-op when already identical.
- Fail-closed rejection of diverged forks (`FORK_DIVERGED`), shared/non-Steve identity (`IDENTITY_MISMATCH`), disallowed branches (`data`), mismatched expected SHAs, and insecure non-loopback URLs.
- Stale PR merge update preserving reviewed blobs, 2-parent merge ancestry, active zero-bypass MR01 Rulesets, fresh `main-tests`, stale-approval detection + self-approval exclusion, and independent exact-head approval verification.
- `#527` async & retry regressions: delayed head after `202` → `update_pending`, queued/in-progress CI → `ci_pending`, read-only resume completing with strictly 1 total `PUT`, already-current (`behind_by === 0`) retry enforcing parity/CI/approval without writing, and strict `mergeable: null` refusal (`PR_MERGEABILITY_PENDING`) with zero `PUT`s.
- Hard fail-closed rejections on wrong `expectedHeadSha`, merge conflicts, non-Steve PRs, Ruleset bypasses, post-update file mutations, single-parent rebases, and completed failed CI (`CI_FAILED`).

---

## 3. Live Host Discovery & Remaining Blocker (`#530`, Handoff `#65`)

Verified under Steve's live post-restart session (`2026-12-28`):
- **`get_me` identity:** confirmed `geministeve` (`id: 372034812`).
- **`rblvnt-github_rblvnt-fork-sync` (`sync_fork_branch`):** **discovered**; read-only previews (`{ branch: "main" }` and `{ branch: "rblvnt.agents" }`, zero SHA args, zero writes) both returned sanitized error `{"error":"missing_credential"}`.
- **`rblvnt-github_rblvnt-github` (`update_pull_request_branch`):** **still absent** (remote `rblvnt-github` still exposes the same 13 tools).
- **Host setup ownership:** Sirena / host plugin admin resolves credential wiring for `rblvnt-fork-sync` and PR branch update tool exposure without expanding token scopes, disabling lockdown, or lifting the `#420` hold.

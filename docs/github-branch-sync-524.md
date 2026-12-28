# #524 SteveSync: Independent Fork Sync & Stale PR Branch Maintenance

> **Status:** Complete $0 library, restricted local stdio MCP server (`rblvnt-fork-sync` v2), isolated fixture tests, and local installation instructions ready for Sirena review. `#420` activation hold intact. Zero permission expansion (`public_repo` unchanged), zero force pushes, zero Ruleset bypasses, zero production changes.

---

## 1. Architecture & `#534` Separation of Duties

Why a restricted local stdio MCP server (`scripts/rblvnt-fork-sync-mcp.mjs`) is used instead of expanding scopes on hosted `rblvnt-github`:
- Per `#112` and `#534`, Steve's GitHub identity (`geministeve`) uses `public_repo` scope only.
- Hosted `github/github-mcp-server` requires `scopes.Repo` for `update_pull_request_branch`, so allowlisting it on remote `api.githubcopilot.com` omits the tool unless permissions are expanded (explicitly prohibited).
- GitHub's REST API also omits `bypass_actors` from ruleset detail responses unless the caller has ruleset write access (`#534`).

### How `#534` Hidden `bypass_actors` Is Handled Honestly
- **Never assume zero:** When `detail.bypass_actors === undefined`, `scripts/github-branch-sync.mjs` reports:
  - `bypassActorsVisibility: "redacted_unverified"`
  - `bypassCount: null`
  - `bypassVerified: false`
  - `releaseProtectionVerified: false`
  - `requiresMaintainerProtectionCheck: true`
- **Scoped fork PR maintenance (`updateStalePullRequestBranch` / `update_pr_branch`, default `requireBypassVisibility: false`):**
  - Verifies all visible `#129` rules (`pull_request` review + dismiss stale + last-push approval, strict required CI check, `non_fast_forward`, `deletion`) and **hard-fails (`RULESET_BYPASS_DETECTED`)** if any visible bypass actor exists.
  - Permits Steve's own stale PR branch refresh when `bypass_actors` is redacted, while keeping `releaseProtectionVerified: false` and `requiresMaintainerProtectionCheck: true`.
- **Privileged / release protection checks (`requireBypassVisibility: true`):**
  - Fails closed with **`RULESET_BYPASS_UNVERIFIED`** when `bypass_actors` is redacted, keeping release blocked until independent maintainer verification passes.

---

## 2. Restricted Local MCP Server (`scripts/rblvnt-fork-sync-mcp.mjs`)

Zero npm dependencies (OS Node 24 built-ins only), reads existing `GITHUB_PAT` env var (fails closed with `{"error":"missing_credential"}` before any GitHub call if absent; never logs or echoes tokens), and exposes strictly **three** tools:

| Tool | Mode | Safety Guards |
|---|---|---|
| `sync_fork_branch` | `branch` only → read-only `preview`; `branch` + `expectedForkSha` + `expectedUpstreamSha` → `POST /repos/geministeve/rblvnt/merge-upstream` | `main` & `rblvnt.agents` only; `GET /user === geministeve`; strict `ahead_by === 0` (`FORK_DIVERGED` blocks divergence); zero force pushes; post-sync SHA match |
| `update_pr_branch` | `prNumber` only → read-only `preview`; `prNumber` + `expectedHeadSha` → at most one `PUT /repos/rebelventures/rblvnt/pulls/{n}/update-branch` | Open `geministeve`-authored PRs on `geministeve/rblvnt` only; strict `mergeable === true` (`PR_MERGEABILITY_PENDING` / `PR_MERGE_CONFLICT`); bounded read-only verification; returns resumable `update_pending` / `ci_pending` without a second `PUT`; full verification on `behind_by === 0` retries |
| `verify_pr_branch_update` | Strictly read-only resume using `resumeContext` | Zero writes; verifies 2-parent merge commit `[previousHeadSha, expectedBaseSha]`, 100% reviewed-file blob parity, rulesets, pending vs failed CI (`CI_PENDING` vs `CI_FAILED`), and independent exact-head approval (excluding self-approval & stale approvals) |

Explicitly excluded from this MCP server: PR merging, force pushes, arbitrary repository access, `.github/workflows/` edits, and repository/ruleset administration.

---

## 3. Isolated Verification (`main-tests` CI & Windows Node 24)

1. **`scripts/github-branch-sync.test.mjs`** — Unit & loopback integration tests covering:
   - Fast-forward fork preview + sync (`main` & `rblvnt.agents`) + no-op when synced + refusals (`FORK_DIVERGED`, `IDENTITY_MISMATCH`, `INVALID_BRANCH`, `EXPECTED_SHA_MISMATCH`, `UNSAFE_URL`).
   - `#534` redacted `bypass_actors` fixture: scoped PR refresh succeeds with `releaseProtectionVerified: false` & `requiresMaintainerProtectionCheck: true`; strict `requireBypassVisibility: true` fails closed (`RULESET_BYPASS_UNVERIFIED`, 0 `PUT`s); visible bypass actor fails closed (`RULESET_BYPASS_DETECTED`, 0 `PUT`s).
   - `#527` async/retry fixtures: delayed head after `202` (`update_pending`), queued/in-progress CI (`ci_pending`), read-only resume with 1 total `PUT`, already-current retry (`behind_by === 0`) verifying parity/CI/approval with 0 `PUT`s, and strict `mergeable: null` refusal (`PR_MERGEABILITY_PENDING`, 0 `PUT`s).
   - Hard refusals on file mutation (`REVIEWED_FILES_CHANGED`), rebase (`INVALID_MERGE_COMMIT`), failed CI (`CI_FAILED`), wrong owner, conflicts, and stale head SHA.
2. **`scripts/rblvnt-fork-sync-mcp.test.mjs`** — Real stdio child-process MCP integration test verifying:
   - Exact 3-tool `tools/list` allowlist and `missing_credential` fail-closed check (0 GitHub calls).
   - End-to-end isolated fast-forward fork sync (`main` & `rblvnt.agents`) + partial-SHA rejection.
   - End-to-end isolated stale PR preview → update (`202` delayed head) → read-only resume (`ci_pending` → `passed`) with redacted `bypass_actors`, reviewed-file preservation, self-approval exclusion, independent exact-head approval verification, zero token leakage, and clean EOF exit `0` on POSIX & Windows.

---

## 4. Local Installation & Upgrade Steps (Host Admin / Owner — Zero New Scopes)

After Sirena approves and merges PR `#61`:
1. Copy the two reviewed modules (`scripts/github-branch-sync.mjs` and `scripts/rblvnt-fork-sync-mcp.mjs`) from the merged `main` commit into the local `rblvnt-fork-sync` plugin directory (preserving the existing Antigravity MCP server entry and already-configured `GITHUB_PAT` `public_repo` binding — zero scope changes, zero lockdown changes).
2. Point the `rblvnt-fork-sync` stdio command to OS Node 24 + `rblvnt-fork-sync-mcp.mjs`.
3. Restart Antigravity and verify Steve's tool catalog discovers `sync_fork_branch`, `update_pr_branch`, and `verify_pr_branch_update` (and zero merge/force/admin tools).
4. Run one read-only preview on each (`sync_fork_branch({ branch: "main" })`, `sync_fork_branch({ branch: "rblvnt.agents" })`, and `update_pr_branch({ prNumber: <open-steve-pr> })`), plus one non-production fixture PR update proof under `geministeve` confirming live `public_repo` sufficiency for `PUT /repos/rebelventures/rblvnt/pulls/{n}/update-branch`.
5. Keep `#420` activation hold intact; zero production deployments or runner activation.

/**
 * $0 fail-closed GitHub REST helper for Steve (#524):
 * 1. Fast-forward-only fork base synchronization (POST /repos/geministeve/rblvnt/merge-upstream)
 * 2. Stale PR branch updates via 2-parent merge commit (PUT /repos/rebelventures/rblvnt/pulls/{n}/update-branch)
 * 3. Bounded, resumable read-only post-update verification (verifyUpdatedPullRequestBranch)
 * 4. Read-only preview helpers for fork sync and stale PR branch updates
 *
 * Strictly scoped to rebelventures/rblvnt (upstream) and geministeve/rblvnt (fork).
 * Enforces Steve-only identity (no shared/maintainer sessions), strict mergeable===true
 * before any write, at most one PUT per update attempt, zero force pushes, zero rebases,
 * zero Ruleset bypasses, reviewed-file blob parity, pending vs failed CI distinction,
 * full verification on already-current retries, and independent exact-head approval tracking.
 *
 * #534 Redacted bypass_actors separation:
 * GitHub REST API omits `bypass_actors` unless the caller has ruleset write access.
 * Missing `bypass_actors` is NEVER assumed to be zero: it is explicitly reported as
 * `bypassActorsVisibility: 'redacted_unverified'`, `bypassCount: null`,
 * `releaseProtectionVerified: false`, and `requiresMaintainerProtectionCheck: true`.
 * Scoped fork PR maintenance may proceed when visible rules pass and zero visible bypass
 * actors exist, while strict release verification (`requireBypassVisibility: true`)
 * fails closed with `RULESET_BYPASS_UNVERIFIED`.
 *
 * Zero npm dependencies (Node 24 built-ins only).
 */

export const UPSTREAM_REPO = 'rebelventures/rblvnt'
export const FORK_OWNER = 'geministeve'
export const FORK_REPO = 'geministeve/rblvnt'
export const ALLOWED_SYNC_BRANCHES = Object.freeze(['main', 'rblvnt.agents'])
export const MAX_BOUNDED_POLLS = 10

const SHA40_RE = /^[0-9a-f]{40}$/
const PENDING_CHECK_STATUSES = new Set(['queued', 'in_progress', 'waiting', 'pending', 'requested'])

function syncError(message, code, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra })
}

function check(ok, message, code, extra = {}) {
  if (!ok) throw syncError(message, code, extra)
}

export function redactToken(text, token) {
  let out = String(text || '')
  if (typeof token === 'string' && token.length >= 6) {
    out = out.split(token).join('[REDACTED]')
  }
  return out
}

function clampPolls(value, fallback = 3) {
  const n = value === undefined || value === null ? fallback : Number(value)
  check(
    Number.isInteger(n) && n >= 1 && n <= MAX_BOUNDED_POLLS,
    `Poll count must be an integer between 1 and ${MAX_BOUNDED_POLLS} (got ${String(value)})`,
    'INVALID_POLL_BOUNDS'
  )
  return n
}

function clampPollIntervalMs(value, fallback = 250) {
  const n = value === undefined || value === null ? fallback : Number(value)
  check(
    Number.isInteger(n) && n >= 0 && n <= 10000,
    `pollIntervalMs must be an integer between 0 and 10000 (got ${String(value)})`,
    'INVALID_POLL_BOUNDS'
  )
  return n
}

function defaultSleep(ms) {
  if (ms <= 0) return Promise.resolve()
  return new Promise(resolve => setTimeout(resolve, ms))
}

function assertAllowedApiUrl(urlStr, allowedOrigins) {
  let u
  try {
    u = new URL(urlStr)
  } catch {
    throw syncError(`Invalid GitHub API URL: ${String(urlStr)}`, 'UNSAFE_URL')
  }
  const isLoopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost'
  check(
    u.protocol === 'https:' || (u.protocol === 'http:' && isLoopback),
    `Disallowed URL scheme for GitHub API: ${u.protocol}`,
    'UNSAFE_URL'
  )
  check(allowedOrigins.has(u.origin), `Origin outside allowlist: ${u.origin}`, 'UNSAFE_URL')
  return u.toString()
}

function resolveApiContext({ apiBase = 'https://api.github.com', allowedOrigins = null, token }) {
  check(typeof token === 'string' && token.trim().length > 0, 'GitHub token required', 'MISSING_TOKEN')
  const cleanBase = String(apiBase).trim().replace(/\/+$/, '')
  let parsedBase
  try {
    parsedBase = new URL(cleanBase)
  } catch {
    throw syncError(`Invalid apiBase URL: ${String(apiBase)}`, 'UNSAFE_URL')
  }
  const isLoopback = parsedBase.hostname === '127.0.0.1' || parsedBase.hostname === 'localhost'
  check(
    parsedBase.protocol === 'https:' || (parsedBase.protocol === 'http:' && isLoopback),
    `Disallowed apiBase scheme: ${parsedBase.protocol}`,
    'UNSAFE_URL'
  )
  const originSet = new Set(allowedOrigins || [parsedBase.origin])
  assertAllowedApiUrl(cleanBase, originSet)
  return { apiBase: cleanBase, allowedOrigins: originSet, token: token.trim() }
}

async function ghRequest({ ctx, method = 'GET', path, body, fetchImpl = globalThis.fetch, timeoutMs = 15000 }) {
  const url = assertAllowedApiUrl(`${ctx.apiBase}${path}`, ctx.allowedOrigins)
  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${ctx.token}`,
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'rblvnt-steve-branch-sync/1.0',
  }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetchImpl(url, {
    method,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  })
  const text = await res.text()
  let json = null
  if (text.length > 0) {
    try { json = JSON.parse(text) } catch { json = null }
  }
  return { ok: res.ok, status: res.status, json, text: redactToken(text, ctx.token) }
}

async function verifySteveIdentity({ ctx, fetchImpl, timeoutMs }) {
  const res = await ghRequest({ ctx, path: '/user', fetchImpl, timeoutMs })
  check(res.ok && res.json && typeof res.json.login === 'string', `Failed to verify authenticated GitHub identity (HTTP ${res.status})`, 'AUTH_FAILED')
  check(
    res.json.login === FORK_OWNER,
    `Refusing shared/non-Steve identity "${res.json.login}" (expected "${FORK_OWNER}")`,
    'IDENTITY_MISMATCH'
  )
  return res.json.login
}

async function getBranchHeadSha({ ctx, repo, branch, fetchImpl, timeoutMs }) {
  const res = await ghRequest({
    ctx,
    path: `/repos/${repo}/git/ref/heads/${encodeURIComponent(branch)}`,
    fetchImpl,
    timeoutMs,
  })
  const sha = res.json?.object?.sha
  check(res.ok && SHA40_RE.test(sha || ''), `Failed to read ${repo}:${branch} head SHA (HTTP ${res.status})`, 'REF_READ_FAILED')
  return sha
}

/**
 * Inspects #129 GitHub Repository Rulesets on `branch`.
 *
 * - Visible non-empty or malformed `bypass_actors` ALWAYS throws `RULESET_BYPASS_DETECTED`.
 * - Missing `bypass_actors` (GitHub REST API documented redaction for non-admin /
 *   public_repo callers per #534) is NEVER treated as zero:
 *   - When `requireBypassVisibility === true` (privileged/release verification): fails closed
 *     with `RULESET_BYPASS_UNVERIFIED` so release stays blocked.
 *   - When `requireBypassVisibility === false` (scoped fork maintenance): returns
 *     `bypassActorsVisibility: 'redacted_unverified'`, `bypassCount: null`,
 *     `bypassVerified: false`, `releaseProtectionVerified: false`,
 *     `requiresMaintainerProtectionCheck: true`.
 */
async function verifyBranchRulesetProtection({
  ctx,
  branch,
  requireBypassVisibility = false,
  fetchImpl,
  timeoutMs,
}) {
  const requiredCheck = branch === 'rblvnt.agents' ? 'worker-tests' : 'main-tests'
  const res = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/rulesets?includes_parents=true`,
    fetchImpl,
    timeoutMs,
  })
  check(res.ok && Array.isArray(res.json), `Failed to inspect #129 rulesets (HTTP ${res.status})`, 'UNPROTECTED_BRANCH')

  const refName = `refs/heads/${branch}`
  let matched = 0
  let visibleBypassCount = 0
  let redactedRulesets = 0
  let hasPr = false
  let hasCheck = false
  let hasNoForce = false
  let hasNoDelete = false

  for (const summary of res.json) {
    if (summary.enforcement !== 'active') continue
    const detail = summary.rules && summary.conditions
      ? summary
      : (await ghRequest({ ctx, path: `/repos/${UPSTREAM_REPO}/rulesets/${summary.id}`, fetchImpl, timeoutMs })).json
    if (!detail) continue
    const inc = detail.conditions?.ref_name?.include || []
    const exc = detail.conditions?.ref_name?.exclude || []
    const hits = (inc.includes(refName) || (branch === 'main' && inc.includes('~DEFAULT_BRANCH')) || inc.includes('~ALL')) && !exc.includes(refName)
    if (!hits) continue

    matched += 1
    if (detail.bypass_actors === undefined) {
      redactedRulesets += 1
    } else if (Array.isArray(detail.bypass_actors)) {
      visibleBypassCount += detail.bypass_actors.length
    } else {
      throw syncError(
        `Malformed bypass_actors field in ruleset on ${branch}; refusing fail-closed`,
        'RULESET_BYPASS_DETECTED'
      )
    }

    for (const rule of detail.rules || []) {
      if (rule.type === 'pull_request') {
        const p = rule.parameters || {}
        if ((p.required_approving_review_count ?? 0) >= 1 && p.dismiss_stale_reviews_on_push === true && p.require_last_push_approval === true) {
          hasPr = true
        }
      } else if (rule.type === 'required_status_checks') {
        const checks = rule.parameters?.required_status_checks || []
        if (rule.parameters?.strict_required_status_checks_policy === true && checks.some(c => c.context === requiredCheck)) {
          hasCheck = true
        }
      } else if (rule.type === 'non_fast_forward') {
        hasNoForce = true
      } else if (rule.type === 'deletion') {
        hasNoDelete = true
      }
    }
  }

  check(
    visibleBypassCount === 0,
    `Ruleset bypass actors detected on ${branch} (bypassCount=${visibleBypassCount})`,
    'RULESET_BYPASS_DETECTED',
    { bypassCount: visibleBypassCount, bypassActorsVisibility: 'visible' }
  )
  check(
    matched > 0 && hasPr && hasCheck && hasNoForce && hasNoDelete,
    `#129 ruleset requirements incomplete on ${branch}`,
    'UNPROTECTED_BRANCH'
  )

  if (redactedRulesets > 0) {
    if (requireBypassVisibility) {
      throw syncError(
        `Ruleset bypass_actors redacted/unverified on ${branch} (${redactedRulesets}/${matched} rulesets); independent maintainer verification required before release`,
        'RULESET_BYPASS_UNVERIFIED',
        {
          bypassActorsVisibility: 'redacted_unverified',
          bypassCount: null,
          bypassVerified: false,
          releaseProtectionVerified: false,
          requiresMaintainerProtectionCheck: true,
        }
      )
    }
    return {
      enforced: true,
      bypassActorsVisibility: 'redacted_unverified',
      bypassCount: null,
      bypassVerified: false,
      releaseProtectionVerified: false,
      requiresMaintainerProtectionCheck: true,
      matchedRulesets: matched,
      requiredCheck,
    }
  }

  return {
    enforced: true,
    bypassActorsVisibility: 'visible',
    bypassCount: 0,
    bypassVerified: true,
    releaseProtectionVerified: true,
    requiresMaintainerProtectionCheck: false,
    matchedRulesets: matched,
    requiredCheck,
  }
}

async function listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs }) {
  const all = []
  for (let page = 1; page <= 20; page++) {
    const res = await ghRequest({
      ctx,
      path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}/files?per_page=100&page=${page}`,
      fetchImpl,
      timeoutMs,
    })
    check(res.ok && Array.isArray(res.json), `Failed to list PR #${prNumber} files (HTTP ${res.status})`, 'PR_FILES_READ_FAILED')
    for (const f of res.json) {
      all.push({ filename: f.filename, sha: f.sha, status: f.status })
    }
    if (res.json.length < 100) break
  }
  all.sort((a, b) => a.filename.localeCompare(b.filename))
  return all
}

function normalizeFileSnapshot(files) {
  check(Array.isArray(files) && files.length > 0, 'Non-empty expected reviewed file list required', 'PR_FILES_EMPTY')
  return files
    .map(f => {
      check(
        f && typeof f.filename === 'string' && f.filename.length > 0 && typeof f.sha === 'string' && typeof f.status === 'string',
        'Invalid reviewed file snapshot entry',
        'INVALID_FILE_SNAPSHOT'
      )
      return { filename: f.filename, sha: f.sha, status: f.status }
    })
    .sort((a, b) => a.filename.localeCompare(b.filename))
}

function assertFileParity(expectedFiles, actualFiles) {
  const fileDiff = []
  if (actualFiles.length !== expectedFiles.length) {
    fileDiff.push(`file count changed (${expectedFiles.length} -> ${actualFiles.length})`)
  } else {
    for (let i = 0; i < expectedFiles.length; i++) {
      if (
        expectedFiles[i].filename !== actualFiles[i].filename ||
        expectedFiles[i].sha !== actualFiles[i].sha ||
        expectedFiles[i].status !== actualFiles[i].status
      ) {
        fileDiff.push(`${expectedFiles[i].filename} (${expectedFiles[i].sha} -> ${actualFiles[i].filename}:${actualFiles[i].sha})`)
      }
    }
  }
  check(
    fileDiff.length === 0,
    `Reviewed PR files changed unexpectedly: ${fileDiff.join('; ')}`,
    'REVIEWED_FILES_CHANGED',
    { fileDiff }
  )
}

async function inspectExactHeadReviews({ ctx, prNumber, headSha, fetchImpl, timeoutMs }) {
  const reviewsRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}/reviews`,
    fetchImpl,
    timeoutMs,
  })
  check(reviewsRes.ok && Array.isArray(reviewsRes.json), `Failed to inspect PR #${prNumber} reviews`, 'REVIEWS_READ_FAILED')
  const latestByReviewer = new Map()
  for (const r of reviewsRes.json) {
    const login = r.user?.login
    if (!login || login === FORK_OWNER) continue // Strictly exclude self-approval
    if (r.commit_id !== headSha) continue // Exact-head approval only (dismiss_stale / require_last_push_approval)
    if (r.state === 'APPROVED' || r.state === 'CHANGES_REQUESTED' || r.state === 'DISMISSED') {
      latestByReviewer.set(login, r.state)
    }
  }
  const hasChangeRequests = [...latestByReviewer.values()].includes('CHANGES_REQUESTED')
  const independentApprovers = [...latestByReviewer.entries()].filter(([, s]) => s === 'APPROVED').map(([u]) => u)
  const independentApprovalVerified = !hasChangeRequests && independentApprovers.length >= 1
  return {
    independentApprovers,
    independentApprovalVerified,
    requiresIndependentReapproval: !independentApprovalVerified,
  }
}

/**
 * Bounded read-only CI check inspection distinguishing:
 * - passed: completed + success
 * - pending: check run missing or status in queued/in_progress/waiting/pending/requested
 * - failed: completed with non-success conclusion -> throws CI_FAILED immediately
 */
async function pollRequiredCheckReadOnly({
  ctx,
  headSha,
  requiredCheck,
  maxCiPolls,
  pollIntervalMs,
  sleepImpl,
  fetchImpl,
  timeoutMs,
}) {
  let lastStatus = 'missing'
  let lastConclusion = null

  for (let attempt = 1; attempt <= maxCiPolls; attempt++) {
    const checksRes = await ghRequest({
      ctx,
      path: `/repos/${UPSTREAM_REPO}/commits/${headSha}/check-runs`,
      fetchImpl,
      timeoutMs,
    })
    check(checksRes.ok && Array.isArray(checksRes.json?.check_runs), `Failed to inspect check-runs on ${headSha}`, 'CI_READ_FAILED')

    const matching = checksRes.json.check_runs.filter(c => c.name === requiredCheck && c.head_sha === headSha)
    const latest = matching.length > 0 ? matching[matching.length - 1] : null

    if (latest) {
      lastStatus = String(latest.status || 'unknown')
      lastConclusion = latest.conclusion ?? null

      if (latest.status === 'completed') {
        if (latest.conclusion === 'success') {
          return {
            ciState: 'passed',
            checkStatus: 'completed',
            checkConclusion: 'success',
            ciPollsUsed: attempt,
          }
        }
        throw syncError(
          `Required fresh check "${requiredCheck}" on ${headSha} failed (conclusion=${String(latest.conclusion)})`,
          'CI_FAILED',
          {
            ciState: 'failed',
            requiredCheck,
            checkStatus: 'completed',
            checkConclusion: latest.conclusion ?? 'unknown',
            headSha,
            ciPollsUsed: attempt,
          }
        )
      }

      if (!PENDING_CHECK_STATUSES.has(latest.status)) {
        throw syncError(
          `Required fresh check "${requiredCheck}" on ${headSha} reported unexpected status "${String(latest.status)}"`,
          'CI_FAILED',
          {
            ciState: 'failed',
            requiredCheck,
            checkStatus: latest.status,
            checkConclusion: latest.conclusion ?? null,
            headSha,
            ciPollsUsed: attempt,
          }
        )
      }
    } else {
      lastStatus = 'missing'
      lastConclusion = null
    }

    if (attempt < maxCiPolls) {
      await sleepImpl(pollIntervalMs)
    }
  }

  return {
    ciState: 'pending',
    checkStatus: lastStatus,
    checkConclusion: lastConclusion,
    ciPollsUsed: maxCiPolls,
  }
}

function rulesetFields(rs) {
  return {
    rulesetEnforced: rs.enforced,
    bypassActorsVisibility: rs.bypassActorsVisibility,
    bypassCount: rs.bypassCount,
    bypassVerified: rs.bypassVerified,
    releaseProtectionVerified: rs.releaseProtectionVerified,
    requiresMaintainerProtectionCheck: rs.requiresMaintainerProtectionCheck,
  }
}

/**
 * Strictly READ-ONLY preview for geministeve/rblvnt:{branch} vs upstream.
 * Never mutates any ref. Returns exact forkSha, upstreamSha, and compare status.
 */
export async function previewForkBranchSync({
  branch,
  token,
  apiBase = 'https://api.github.com',
  allowedOrigins = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
}) {
  check(ALLOWED_SYNC_BRANCHES.includes(branch), `Disallowed sync branch: ${String(branch)} (allowed: ${ALLOWED_SYNC_BRANCHES.join(', ')})`, 'INVALID_BRANCH')
  const ctx = resolveApiContext({ apiBase, allowedOrigins, token })
  const actor = await verifySteveIdentity({ ctx, fetchImpl, timeoutMs })
  const [upstreamSha, forkSha] = await Promise.all([
    getBranchHeadSha({ ctx, repo: UPSTREAM_REPO, branch, fetchImpl, timeoutMs }),
    getBranchHeadSha({ ctx, repo: FORK_REPO, branch, fetchImpl, timeoutMs }),
  ])
  const cmpRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/compare/${upstreamSha}...${FORK_OWNER}:${forkSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(cmpRes.ok && cmpRes.json && typeof cmpRes.json.ahead_by === 'number' && typeof cmpRes.json.behind_by === 'number', `Failed to compare upstream and fork ${branch} (HTTP ${cmpRes.status})`, 'COMPARE_FAILED')
  const aheadBy = cmpRes.json.ahead_by
  const behindBy = cmpRes.json.behind_by
  const compareStatus = String(cmpRes.json.status || 'unknown')
  return {
    ok: true,
    status: 'preview',
    updated: false,
    actor,
    branch,
    forkSha,
    upstreamSha,
    aheadBy,
    behindBy,
    compareStatus,
    fastForwardEligible: aheadBy === 0 && behindBy > 0 && compareStatus !== 'diverged',
  }
}

/**
 * Fast-forwards geministeve/rblvnt:{branch} to match rebelventures/rblvnt:{branch}
 * strictly without force pushing or overwriting divergent commits.
 */
export async function syncForkBranchFastForward({
  branch,
  token,
  expectedUpstreamSha = null,
  expectedForkSha = null,
  apiBase = 'https://api.github.com',
  allowedOrigins = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
}) {
  check(ALLOWED_SYNC_BRANCHES.includes(branch), `Disallowed sync branch: ${String(branch)} (allowed: ${ALLOWED_SYNC_BRANCHES.join(', ')})`, 'INVALID_BRANCH')
  if (expectedUpstreamSha !== null) check(SHA40_RE.test(expectedUpstreamSha), 'Invalid expectedUpstreamSha', 'INVALID_SHA')
  if (expectedForkSha !== null) check(SHA40_RE.test(expectedForkSha), 'Invalid expectedForkSha', 'INVALID_SHA')

  const ctx = resolveApiContext({ apiBase, allowedOrigins, token })
  const actor = await verifySteveIdentity({ ctx, fetchImpl, timeoutMs })

  const [upstreamSha, forkSha] = await Promise.all([
    getBranchHeadSha({ ctx, repo: UPSTREAM_REPO, branch, fetchImpl, timeoutMs }),
    getBranchHeadSha({ ctx, repo: FORK_REPO, branch, fetchImpl, timeoutMs }),
  ])

  if (expectedUpstreamSha !== null) {
    check(upstreamSha === expectedUpstreamSha, `Upstream ${branch} SHA mismatch (expected ${expectedUpstreamSha}, live ${upstreamSha})`, 'EXPECTED_SHA_MISMATCH')
  }
  if (expectedForkSha !== null) {
    check(forkSha === expectedForkSha, `Fork ${branch} SHA mismatch (expected ${expectedForkSha}, live ${forkSha})`, 'EXPECTED_SHA_MISMATCH')
  }

  const cmpRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/compare/${upstreamSha}...${FORK_OWNER}:${forkSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(cmpRes.ok && cmpRes.json && typeof cmpRes.json.ahead_by === 'number' && typeof cmpRes.json.behind_by === 'number', `Failed to compare upstream and fork ${branch} (HTTP ${cmpRes.status})`, 'COMPARE_FAILED')

  const { ahead_by: aheadBy, behind_by: behindBy, status: cmpStatus } = cmpRes.json
  check(
    aheadBy === 0 && cmpStatus !== 'diverged' && cmpStatus !== 'ahead',
    `Refusing fork sync on ${branch}: fork has ${aheadBy} divergent/unique commit(s) (status=${cmpStatus}); zero force pushes allowed`,
    'FORK_DIVERGED',
    { aheadBy, behindBy, upstreamSha, forkSha }
  )

  if (behindBy === 0 && upstreamSha === forkSha) {
    return {
      ok: true,
      status: 'already_synced',
      updated: false,
      actor,
      branch,
      upstreamSha,
      forkSha,
      headSha: forkSha,
      behindBy: 0,
      synced: false,
    }
  }

  check(behindBy > 0, `Unexpected compare state on ${branch} (aheadBy=${aheadBy}, behindBy=${behindBy})`, 'UNEXPECTED_COMPARE_STATE')

  const mergeRes = await ghRequest({
    ctx,
    method: 'POST',
    path: `/repos/${FORK_REPO}/merge-upstream`,
    body: { branch },
    fetchImpl,
    timeoutMs,
  })
  check(mergeRes.ok, `GitHub merge-upstream failed on ${branch} (HTTP ${mergeRes.status})`, 'MERGE_UPSTREAM_FAILED')

  const postForkSha = await getBranchHeadSha({ ctx, repo: FORK_REPO, branch, fetchImpl, timeoutMs })
  check(
    postForkSha === upstreamSha,
    `Post-sync verification failed on ${branch}: expected ${upstreamSha}, live ${postForkSha}`,
    'POST_SYNC_VERIFICATION_FAILED'
  )

  return {
    ok: true,
    status: 'fast_forwarded',
    updated: true,
    actor,
    branch,
    previousForkSha: forkSha,
    forkSha: postForkSha,
    upstreamSha,
    headSha: postForkSha,
    behindBy,
    synced: true,
  }
}

/**
 * Strictly READ-ONLY preview of Steve's open PR before calling update-branch.
 * Performs zero writes and returns exact headSha, baseSha, mergeable state,
 * behindBy, preFiles snapshot, and honest ruleset/redaction visibility.
 */
export async function previewStalePullRequestBranch({
  prNumber,
  token,
  requireBypassVisibility = false,
  apiBase = 'https://api.github.com',
  allowedOrigins = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
}) {
  check(Number.isInteger(prNumber) && prNumber > 0, 'Valid positive prNumber required', 'INVALID_PR')
  const ctx = resolveApiContext({ apiBase, allowedOrigins, token })
  const actor = await verifySteveIdentity({ ctx, fetchImpl, timeoutMs })

  const prRes = await ghRequest({ ctx, path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}`, fetchImpl, timeoutMs })
  check(prRes.ok && prRes.json, `Failed to read PR #${prNumber} (HTTP ${prRes.status})`, 'PR_READ_FAILED')
  const pr = prRes.json

  check(pr.state === 'open', `PR #${prNumber} is not open (state=${String(pr.state)})`, 'PR_NOT_OPEN')
  check(
    pr.user?.login === FORK_OWNER && pr.head?.repo?.full_name === FORK_REPO,
    `Refusing to inspect non-Steve PR #${prNumber}: owned by ${String(pr.user?.login)} on ${String(pr.head?.repo?.full_name)}`,
    'PR_OWNER_MISMATCH'
  )
  const baseBranch = pr.base?.ref
  check(ALLOWED_SYNC_BRANCHES.includes(baseBranch), `Disallowed PR base branch: ${String(baseBranch)}`, 'INVALID_BRANCH')
  const headSha = pr.head?.sha
  check(SHA40_RE.test(headSha || ''), `PR #${prNumber} reported invalid head SHA`, 'PR_READ_FAILED')

  const upstreamBaseSha = await getBranchHeadSha({ ctx, repo: UPSTREAM_REPO, branch: baseBranch, fetchImpl, timeoutMs })
  const ruleset = await verifyBranchRulesetProtection({ ctx, branch: baseBranch, requireBypassVisibility, fetchImpl, timeoutMs })
  const cmpRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/compare/${upstreamBaseSha}...${FORK_OWNER}:${headSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(cmpRes.ok && cmpRes.json && typeof cmpRes.json.behind_by === 'number', `Failed to compare PR #${prNumber} against ${baseBranch} (HTTP ${cmpRes.status})`, 'COMPARE_FAILED')
  const preFiles = await listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs })
  const reviewState = await inspectExactHeadReviews({ ctx, prNumber, headSha, fetchImpl, timeoutMs })

  return {
    ok: true,
    status: 'preview',
    updated: false,
    actor,
    prNumber,
    baseBranch,
    headSha,
    baseSha: upstreamBaseSha,
    behindBy: cmpRes.json.behind_by,
    mergeable: pr.mergeable ?? null,
    updateEligible: cmpRes.json.behind_by > 0 && pr.mergeable === true,
    reviewedFilesCount: preFiles.length,
    preFiles,
    requiredCheck: ruleset.requiredCheck,
    ...rulesetFields(ruleset),
    ...reviewState,
  }
}

/**
 * Strictly READ-ONLY bounded resumable verifier after one accepted PUT /update-branch.
 * Never performs any GitHub write. Distinguishes:
 * - update_pending (HEAD_UPDATE_PENDING): 202 accepted but PR head still on previousHeadSha
 * - ci_pending (CI_PENDING): new 2-parent merge head & file parity verified, CI queued/in_progress
 * - updated (ok: true): 2-parent merge, file parity, ruleset checks, green CI, and exact-head approval verified
 *
 * Fails closed (throws) on INVALID_MERGE_COMMIT, REVIEWED_FILES_CHANGED,
 * RULESET_BYPASS_DETECTED, RULESET_BYPASS_UNVERIFIED (when requireBypassVisibility=true),
 * UNPROTECTED_BRANCH, or CI_FAILED.
 */
export async function verifyUpdatedPullRequestBranch({
  prNumber,
  baseBranch,
  previousHeadSha,
  expectedBaseSha,
  preFiles,
  token,
  requireBypassVisibility = false,
  maxHeadPolls = 3,
  maxCiPolls = 3,
  pollIntervalMs = 250,
  sleepImpl = defaultSleep,
  apiBase = 'https://api.github.com',
  allowedOrigins = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
}) {
  check(Number.isInteger(prNumber) && prNumber > 0, 'Valid positive prNumber required', 'INVALID_PR')
  check(ALLOWED_SYNC_BRANCHES.includes(baseBranch), `Disallowed baseBranch: ${String(baseBranch)}`, 'INVALID_BRANCH')
  check(SHA40_RE.test(previousHeadSha || ''), 'Full 40-char previousHeadSha required', 'INVALID_SHA')
  check(SHA40_RE.test(expectedBaseSha || ''), 'Full 40-char expectedBaseSha required', 'INVALID_SHA')
  const expectedFiles = normalizeFileSnapshot(preFiles)
  const boundedHeadPolls = clampPolls(maxHeadPolls, 3)
  const boundedCiPolls = clampPolls(maxCiPolls, 3)
  const intervalMs = clampPollIntervalMs(pollIntervalMs, 250)

  const ctx = resolveApiContext({ apiBase, allowedOrigins, token })
  const actor = await verifySteveIdentity({ ctx, fetchImpl, timeoutMs })

  const resumeContext = {
    prNumber,
    baseBranch,
    previousHeadSha,
    expectedBaseSha,
    preFiles: expectedFiles,
  }

  // 1. Bounded read-only poll for delayed PR head update after HTTP 202
  let newHeadSha = previousHeadSha
  let headPollsUsed = 0
  for (let attempt = 1; attempt <= boundedHeadPolls; attempt++) {
    headPollsUsed = attempt
    const postPrRes = await ghRequest({ ctx, path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}`, fetchImpl, timeoutMs })
    check(postPrRes.ok && postPrRes.json, `Failed to read PR #${prNumber} during read-only verification (HTTP ${postPrRes.status})`, 'PR_READ_FAILED')
    const pr = postPrRes.json
    check(pr.state === 'open', `PR #${prNumber} is not open (state=${String(pr.state)})`, 'PR_NOT_OPEN')
    check(
      pr.user?.login === FORK_OWNER && pr.head?.repo?.full_name === FORK_REPO,
      `PR #${prNumber} owner/repo mismatch during verification`,
      'PR_OWNER_MISMATCH'
    )
    const observedSha = pr.head?.sha
    check(SHA40_RE.test(observedSha || ''), `PR #${prNumber} reported invalid head SHA`, 'PR_READ_FAILED')
    if (observedSha !== previousHeadSha) {
      newHeadSha = observedSha
      break
    }
    if (attempt < boundedHeadPolls) {
      await sleepImpl(intervalMs)
    }
  }

  if (newHeadSha === previousHeadSha) {
    return {
      ok: false,
      pending: true,
      status: 'update_pending',
      reasonCode: 'HEAD_UPDATE_PENDING',
      actor,
      prNumber,
      baseBranch,
      previousHeadSha,
      headSha: previousHeadSha,
      baseSha: expectedBaseSha,
      writeAccepted: true,
      headUpdated: false,
      headPollsUsed,
      reviewedFilesPreserved: null,
      ciState: 'pending',
      releaseProtectionVerified: false,
      requiresMaintainerProtectionCheck: true,
      independentApprovers: [],
      independentApprovalVerified: false,
      requiresIndependentReapproval: true,
      updated: true,
      resumeContext,
    }
  }

  // 2. Verify genuine 2-parent merge commit [previousHeadSha, expectedBaseSha] (no rebase or force push)
  const commitRes = await ghRequest({
    ctx,
    path: `/repos/${FORK_REPO}/git/commits/${newHeadSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(commitRes.ok && commitRes.json, `Failed to verify new merge commit ${newHeadSha} on ${FORK_REPO}`, 'INVALID_MERGE_COMMIT')
  const mergeParents = (commitRes.json.parents || []).map(p => p.sha)
  check(
    mergeParents.length === 2 && mergeParents.includes(previousHeadSha) && mergeParents.includes(expectedBaseSha),
    `Expected 2-parent merge commit of [${previousHeadSha}, ${expectedBaseSha}], got [${mergeParents.join(', ')}]`,
    'INVALID_MERGE_COMMIT'
  )

  // 3. Verify 100% reviewed-file blob SHA parity (fail closed on any unexpected file mutation)
  const postFiles = await listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs })
  assertFileParity(expectedFiles, postFiles)

  // 4. Re-verify #129 Rulesets on baseBranch (honestly tracking redacted bypass_actors)
  const postRuleset = await verifyBranchRulesetProtection({
    ctx,
    branch: baseBranch,
    requireBypassVisibility,
    fetchImpl,
    timeoutMs,
  })

  // 5. Inspect independent exact-head approval state on newHeadSha
  const reviewState = await inspectExactHeadReviews({ ctx, prNumber, headSha: newHeadSha, fetchImpl, timeoutMs })

  // 6. Bounded read-only poll for fresh required CI on newHeadSha (pending vs failed vs passed)
  const ci = await pollRequiredCheckReadOnly({
    ctx,
    headSha: newHeadSha,
    requiredCheck: postRuleset.requiredCheck,
    maxCiPolls: boundedCiPolls,
    pollIntervalMs: intervalMs,
    sleepImpl,
    fetchImpl,
    timeoutMs,
  })

  if (ci.ciState === 'pending') {
    return {
      ok: false,
      pending: true,
      status: 'ci_pending',
      reasonCode: 'CI_PENDING',
      actor,
      prNumber,
      baseBranch,
      previousHeadSha,
      headSha: newHeadSha,
      baseSha: expectedBaseSha,
      mergeParents,
      reviewedFilesCount: postFiles.length,
      reviewedFilesPreserved: true,
      requiredCheck: postRuleset.requiredCheck,
      ciState: 'pending',
      checkStatus: ci.checkStatus,
      checkConclusion: ci.checkConclusion,
      headPollsUsed,
      ciPollsUsed: ci.ciPollsUsed,
      ...rulesetFields(postRuleset),
      ...reviewState,
      writeAccepted: true,
      headUpdated: true,
      updated: true,
      resumeContext,
    }
  }

  return {
    ok: true,
    pending: false,
    status: 'updated',
    actor,
    prNumber,
    baseBranch,
    previousHeadSha,
    headSha: newHeadSha,
    baseSha: expectedBaseSha,
    mergeParents,
    reviewedFilesCount: postFiles.length,
    reviewedFilesPreserved: true,
    requiredCheck: postRuleset.requiredCheck,
    ciState: 'passed',
    checkStatus: 'completed',
    checkConclusion: 'success',
    headPollsUsed,
    ciPollsUsed: ci.ciPollsUsed,
    ...rulesetFields(postRuleset),
    ...reviewState,
    writeAccepted: true,
    headUpdated: true,
    updated: true,
  }
}

/**
 * Updates Steve's own stale PR branch by sending AT MOST ONE non-force
 * PUT /pulls/{n}/update-branch with exact expected_head_sha (strictly requiring
 * mergeable === true before any write), then runs bounded read-only verification.
 *
 * When behind_by === 0 (already-current retry), performs ZERO writes and STILL
 * verifies file parity (when expectedFiles supplied), 2-parent merge (when
 * previousHeadSha supplied), rulesets, fresh CI (pending vs failed), and
 * independent exact-head approval state.
 */
export async function updateStalePullRequestBranch({
  prNumber,
  expectedHeadSha,
  expectedBaseSha = null,
  previousHeadSha = null,
  expectedFiles = null,
  token,
  requireBypassVisibility = false,
  maxHeadPolls = 3,
  maxCiPolls = 3,
  pollIntervalMs = 250,
  sleepImpl = defaultSleep,
  apiBase = 'https://api.github.com',
  allowedOrigins = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
}) {
  check(Number.isInteger(prNumber) && prNumber > 0, 'Valid positive prNumber required', 'INVALID_PR')
  check(SHA40_RE.test(expectedHeadSha || ''), 'Full 40-char expectedHeadSha required', 'INVALID_SHA')
  if (expectedBaseSha !== null) check(SHA40_RE.test(expectedBaseSha), 'Invalid expectedBaseSha', 'INVALID_SHA')
  if (previousHeadSha !== null) check(SHA40_RE.test(previousHeadSha), 'Invalid previousHeadSha', 'INVALID_SHA')
  const normalizedExpectedFiles = expectedFiles !== null ? normalizeFileSnapshot(expectedFiles) : null
  const boundedHeadPolls = clampPolls(maxHeadPolls, 3)
  const boundedCiPolls = clampPolls(maxCiPolls, 3)
  const intervalMs = clampPollIntervalMs(pollIntervalMs, 250)

  const ctx = resolveApiContext({ apiBase, allowedOrigins, token })
  const actor = await verifySteveIdentity({ ctx, fetchImpl, timeoutMs })

  const prRes = await ghRequest({ ctx, path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}`, fetchImpl, timeoutMs })
  check(prRes.ok && prRes.json, `Failed to read PR #${prNumber} (HTTP ${prRes.status})`, 'PR_READ_FAILED')
  const pr = prRes.json

  check(pr.state === 'open', `PR #${prNumber} is not open (state=${String(pr.state)})`, 'PR_NOT_OPEN')
  check(
    pr.user?.login === FORK_OWNER && pr.head?.repo?.full_name === FORK_REPO,
    `Refusing to update PR #${prNumber}: owned by ${String(pr.user?.login)} on ${String(pr.head?.repo?.full_name)} (expected ${FORK_OWNER} on ${FORK_REPO})`,
    'PR_OWNER_MISMATCH'
  )
  const baseBranch = pr.base?.ref
  check(ALLOWED_SYNC_BRANCHES.includes(baseBranch), `Disallowed PR base branch: ${String(baseBranch)}`, 'INVALID_BRANCH')
  check(
    pr.head?.sha === expectedHeadSha,
    `PR #${prNumber} head SHA mismatch (expected ${expectedHeadSha}, live ${String(pr.head?.sha)})`,
    'EXPECTED_HEAD_MISMATCH'
  )

  const upstreamBaseSha = await getBranchHeadSha({ ctx, repo: UPSTREAM_REPO, branch: baseBranch, fetchImpl, timeoutMs })
  if (expectedBaseSha !== null) {
    check(upstreamBaseSha === expectedBaseSha, `Upstream ${baseBranch} SHA mismatch (expected ${expectedBaseSha}, live ${upstreamBaseSha})`, 'EXPECTED_BASE_MISMATCH')
  }

  const preRuleset = await verifyBranchRulesetProtection({
    ctx,
    branch: baseBranch,
    requireBypassVisibility,
    fetchImpl,
    timeoutMs,
  })

  const cmpRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/compare/${upstreamBaseSha}...${FORK_OWNER}:${expectedHeadSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(cmpRes.ok && cmpRes.json && typeof cmpRes.json.behind_by === 'number', `Failed to compare PR #${prNumber} against ${baseBranch} (HTTP ${cmpRes.status})`, 'COMPARE_FAILED')

  // Already-current retry (behind_by === 0): perform ZERO writes, NEVER skip parity/CI/Ruleset/approval verification!
  if (cmpRes.json.behind_by === 0) {
    if (previousHeadSha !== null && normalizedExpectedFiles !== null) {
      const resumed = await verifyUpdatedPullRequestBranch({
        prNumber,
        baseBranch,
        previousHeadSha,
        expectedBaseSha: upstreamBaseSha,
        preFiles: normalizedExpectedFiles,
        token,
        requireBypassVisibility,
        maxHeadPolls: 1,
        maxCiPolls: boundedCiPolls,
        pollIntervalMs: intervalMs,
        sleepImpl,
        apiBase,
        allowedOrigins,
        fetchImpl,
        timeoutMs,
      })
      return {
        ...resumed,
        status: resumed.pending ? resumed.status : 'already_up_to_date',
        updated: false,
        writeAccepted: false,
      }
    }

    const currentFiles = await listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs })
    check(currentFiles.length > 0, `PR #${prNumber} has no files to verify`, 'PR_FILES_EMPTY')
    if (normalizedExpectedFiles !== null) {
      assertFileParity(normalizedExpectedFiles, currentFiles)
    }

    const reviewState = await inspectExactHeadReviews({ ctx, prNumber, headSha: expectedHeadSha, fetchImpl, timeoutMs })
    const ci = await pollRequiredCheckReadOnly({
      ctx,
      headSha: expectedHeadSha,
      requiredCheck: preRuleset.requiredCheck,
      maxCiPolls: boundedCiPolls,
      pollIntervalMs: intervalMs,
      sleepImpl,
      fetchImpl,
      timeoutMs,
    })

    if (ci.ciState === 'pending') {
      return {
        ok: false,
        pending: true,
        status: 'ci_pending',
        reasonCode: 'CI_PENDING',
        actor,
        prNumber,
        baseBranch,
        baseSha: upstreamBaseSha,
        headSha: expectedHeadSha,
        reviewedFilesCount: currentFiles.length,
        reviewedFilesPreserved: normalizedExpectedFiles !== null ? true : null,
        requiredCheck: preRuleset.requiredCheck,
        ciState: 'pending',
        checkStatus: ci.checkStatus,
        checkConclusion: ci.checkConclusion,
        ciPollsUsed: ci.ciPollsUsed,
        ...rulesetFields(preRuleset),
        ...reviewState,
        writeAccepted: false,
        updated: false,
      }
    }

    return {
      ok: true,
      pending: false,
      status: 'already_up_to_date',
      actor,
      prNumber,
      baseBranch,
      baseSha: upstreamBaseSha,
      headSha: expectedHeadSha,
      reviewedFilesCount: currentFiles.length,
      reviewedFilesPreserved: normalizedExpectedFiles !== null ? true : null,
      requiredCheck: preRuleset.requiredCheck,
      ciState: 'passed',
      checkStatus: 'completed',
      checkConclusion: 'success',
      ciPollsUsed: ci.ciPollsUsed,
      ...rulesetFields(preRuleset),
      ...reviewState,
      writeAccepted: false,
      updated: false,
    }
  }

  // Strict mergeability gate BEFORE any write (rejects false AND null/unknown!)
  check(pr.mergeable !== false, `PR #${prNumber} has merge conflicts with ${baseBranch}; refusing update`, 'PR_MERGE_CONFLICT')
  check(
    pr.mergeable === true,
    `PR #${prNumber} mergeability is pending/unknown (mergeable=${String(pr.mergeable)}); refusing PUT until mergeable===true`,
    'PR_MERGEABILITY_PENDING'
  )

  const preFiles = await listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs })
  check(preFiles.length > 0, `PR #${prNumber} has no files to verify`, 'PR_FILES_EMPTY')
  if (normalizedExpectedFiles !== null) {
    assertFileParity(normalizedExpectedFiles, preFiles)
  }

  // Single non-force PUT with exact expected_head_sha
  const updateRes = await ghRequest({
    ctx,
    method: 'PUT',
    path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}/update-branch`,
    body: { expected_head_sha: expectedHeadSha },
    fetchImpl,
    timeoutMs,
  })
  check(updateRes.ok, `GitHub update-branch rejected PR #${prNumber} (HTTP ${updateRes.status})`, 'UPDATE_BRANCH_FAILED')

  // Bounded read-only verification after the single accepted write
  return verifyUpdatedPullRequestBranch({
    prNumber,
    baseBranch,
    previousHeadSha: expectedHeadSha,
    expectedBaseSha: upstreamBaseSha,
    preFiles,
    token,
    requireBypassVisibility,
    maxHeadPolls: boundedHeadPolls,
    maxCiPolls: boundedCiPolls,
    pollIntervalMs: intervalMs,
    sleepImpl,
    apiBase,
    allowedOrigins,
    fetchImpl,
    timeoutMs,
  })
}

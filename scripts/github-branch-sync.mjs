/**
 * $0 fail-closed GitHub REST helper for Steve (#524):
 * 1. Fast-forward-only fork base synchronization (POST /repos/geministeve/rblvnt/merge-upstream)
 * 2. Stale PR branch updates via 2-parent merge commit (PUT /repos/rebelventures/rblvnt/pulls/{n}/update-branch)
 *
 * Strictly scoped to rebelventures/rblvnt (upstream) and geministeve/rblvnt (fork).
 * Enforces Steve-only identity (no shared/maintainer sessions), zero force pushes,
 * zero rebases, zero Ruleset bypasses, reviewed-file blob parity, fresh CI checks,
 * and independent exact-head approval tracking. Zero npm dependencies (Node 24 built-ins).
 */

export const UPSTREAM_REPO = 'rebelventures/rblvnt'
export const FORK_OWNER = 'geministeve'
export const FORK_REPO = 'geministeve/rblvnt'
export const ALLOWED_SYNC_BRANCHES = Object.freeze(['main', 'rblvnt.agents'])

const SHA40_RE = /^[0-9a-f]{40}$/

function syncError(message, code, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra })
}

function check(ok, message, code, extra = {}) {
  if (!ok) throw syncError(message, code, extra)
}

function redactToken(text, token) {
  let out = String(text || '')
  if (typeof token === 'string' && token.length >= 6) {
    out = out.split(token).join('[REDACTED]')
  }
  return out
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

async function verifyZeroBypassProtection({ ctx, branch, fetchImpl, timeoutMs }) {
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
  let bypassCount = 0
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
    if (Array.isArray(detail.bypass_actors)) bypassCount += detail.bypass_actors.length
    else bypassCount += 1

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

  check(bypassCount === 0, `Ruleset bypass actors detected on ${branch} (bypassCount=${bypassCount})`, 'RULESET_BYPASS_DETECTED')
  check(
    matched > 0 && hasPr && hasCheck && hasNoForce && hasNoDelete,
    `#129 zero-bypass ruleset requirements incomplete on ${branch}`,
    'UNPROTECTED_BRANCH'
  )
  return { enforced: true, bypassCount: 0, matchedRulesets: matched, requiredCheck }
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
      actor,
      branch,
      upstreamSha,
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
    actor,
    branch,
    previousForkSha: forkSha,
    upstreamSha,
    headSha: postForkSha,
    behindBy,
    synced: true,
  }
}

/**
 * Updates Steve's own stale PR branch by merging upstream base via GitHub's
 * non-force update-branch endpoint with exact expected_head_sha, then verifies:
 * - genuine 2-parent merge commit [expectedHeadSha, upstreamBaseSha] (no rebase/force push)
 * - 100% reviewed-file blob SHA parity (refuses unexpected file mutations)
 * - active #129 zero-bypass Rulesets on baseBranch
 * - fresh required CI check on the new head SHA
 * - independent exact-head approval status (never self-approves)
 */
export async function updateStalePullRequestBranch({
  prNumber,
  expectedHeadSha,
  expectedBaseSha = null,
  token,
  requireGreenCi = true,
  apiBase = 'https://api.github.com',
  allowedOrigins = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
}) {
  check(Number.isInteger(prNumber) && prNumber > 0, 'Valid positive prNumber required', 'INVALID_PR')
  check(SHA40_RE.test(expectedHeadSha || ''), 'Full 40-char expectedHeadSha required', 'INVALID_SHA')
  if (expectedBaseSha !== null) check(SHA40_RE.test(expectedBaseSha), 'Invalid expectedBaseSha', 'INVALID_SHA')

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
  check(pr.mergeable !== false, `PR #${prNumber} has merge conflicts with ${baseBranch}; refusing blind update`, 'PR_MERGE_CONFLICT')

  const upstreamBaseSha = await getBranchHeadSha({ ctx, repo: UPSTREAM_REPO, branch: baseBranch, fetchImpl, timeoutMs })
  if (expectedBaseSha !== null) {
    check(upstreamBaseSha === expectedBaseSha, `Upstream ${baseBranch} SHA mismatch (expected ${expectedBaseSha}, live ${upstreamBaseSha})`, 'EXPECTED_BASE_MISMATCH')
  }

  const preRuleset = await verifyZeroBypassProtection({ ctx, branch: baseBranch, fetchImpl, timeoutMs })

  const cmpRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/compare/${upstreamBaseSha}...${FORK_OWNER}:${expectedHeadSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(cmpRes.ok && cmpRes.json && typeof cmpRes.json.behind_by === 'number', `Failed to compare PR #${prNumber} against ${baseBranch} (HTTP ${cmpRes.status})`, 'COMPARE_FAILED')

  if (cmpRes.json.behind_by === 0) {
    return {
      ok: true,
      status: 'already_up_to_date',
      actor,
      prNumber,
      baseBranch,
      baseSha: upstreamBaseSha,
      headSha: expectedHeadSha,
      rulesetEnforced: preRuleset.enforced,
      bypassCount: preRuleset.bypassCount,
      updated: false,
    }
  }

  const preFiles = await listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs })
  check(preFiles.length > 0, `PR #${prNumber} has no files to verify`, 'PR_FILES_EMPTY')

  const updateRes = await ghRequest({
    ctx,
    method: 'PUT',
    path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}/update-branch`,
    body: { expected_head_sha: expectedHeadSha },
    fetchImpl,
    timeoutMs,
  })
  check(updateRes.ok, `GitHub update-branch rejected PR #${prNumber} (HTTP ${updateRes.status})`, 'UPDATE_BRANCH_FAILED')

  const postPrRes = await ghRequest({ ctx, path: `/repos/${UPSTREAM_REPO}/pulls/${prNumber}`, fetchImpl, timeoutMs })
  check(postPrRes.ok && postPrRes.json, `Failed to re-read PR #${prNumber} after update (HTTP ${postPrRes.status})`, 'PR_READ_FAILED')
  const newHeadSha = postPrRes.json.head?.sha
  check(SHA40_RE.test(newHeadSha || '') && newHeadSha !== expectedHeadSha, `PR #${prNumber} head did not advance cleanly after update-branch`, 'UPDATE_NO_OP')

  // Verify genuine 2-parent merge commit [expectedHeadSha, upstreamBaseSha] (no rebase or force push)
  const commitRes = await ghRequest({
    ctx,
    path: `/repos/${FORK_REPO}/git/commits/${newHeadSha}`,
    fetchImpl,
    timeoutMs,
  })
  check(commitRes.ok && commitRes.json, `Failed to verify new merge commit ${newHeadSha} on ${FORK_REPO}`, 'INVALID_MERGE_COMMIT')
  const mergeParents = (commitRes.json.parents || []).map(p => p.sha)
  check(
    mergeParents.length === 2 && mergeParents.includes(expectedHeadSha) && mergeParents.includes(upstreamBaseSha),
    `Expected 2-parent merge commit of [${expectedHeadSha}, ${upstreamBaseSha}], got [${mergeParents.join(', ')}]`,
    'INVALID_MERGE_COMMIT'
  )

  // Verify 100% reviewed-file blob SHA parity (fail closed on any unexpected file mutation)
  const postFiles = await listAllPullRequestFiles({ ctx, prNumber, fetchImpl, timeoutMs })
  const fileDiff = []
  if (postFiles.length !== preFiles.length) {
    fileDiff.push(`file count changed (${preFiles.length} -> ${postFiles.length})`)
  } else {
    for (let i = 0; i < preFiles.length; i++) {
      if (
        preFiles[i].filename !== postFiles[i].filename ||
        preFiles[i].sha !== postFiles[i].sha ||
        preFiles[i].status !== postFiles[i].status
      ) {
        fileDiff.push(`${preFiles[i].filename} (${preFiles[i].sha} -> ${postFiles[i].filename}:${postFiles[i].sha})`)
      }
    }
  }
  check(
    fileDiff.length === 0,
    `Reviewed PR files changed unexpectedly after branch update: ${fileDiff.join('; ')}`,
    'REVIEWED_FILES_CHANGED',
    { fileDiff }
  )

  // Re-verify #129 zero-bypass Rulesets after update
  const postRuleset = await verifyZeroBypassProtection({ ctx, branch: baseBranch, fetchImpl, timeoutMs })

  // Verify fresh required CI check on the new head SHA
  const checksRes = await ghRequest({
    ctx,
    path: `/repos/${UPSTREAM_REPO}/commits/${newHeadSha}/check-runs`,
    fetchImpl,
    timeoutMs,
  })
  check(checksRes.ok && Array.isArray(checksRes.json?.check_runs), `Failed to inspect check-runs on ${newHeadSha}`, 'CI_READ_FAILED')
  const matchingCheck = checksRes.json.check_runs.find(
    c => c.name === postRuleset.requiredCheck && c.head_sha === newHeadSha && c.status === 'completed'
  )
  const checkConclusion = matchingCheck?.conclusion || 'pending'
  if (requireGreenCi) {
    check(
      checkConclusion === 'success',
      `Required fresh check "${postRuleset.requiredCheck}" on ${newHeadSha} is not green (conclusion=${checkConclusion})`,
      'CI_NOT_GREEN',
      { requiredCheck: postRuleset.requiredCheck, checkConclusion, headSha: newHeadSha }
    )
  }

  // Verify independent exact-head approval gate (never self-approves; ignores stale approvals on previous head)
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
    if (!login || login === FORK_OWNER) continue // Exclude self-reviews strictly
    if (r.commit_id !== newHeadSha) continue // Exact-head approval only (dismiss_stale / require_last_push_approval)
    if (r.state === 'APPROVED' || r.state === 'CHANGES_REQUESTED' || r.state === 'DISMISSED') {
      latestByReviewer.set(login, r.state)
    }
  }
  const hasChangeRequests = [...latestByReviewer.values()].includes('CHANGES_REQUESTED')
  const independentApprovers = [...latestByReviewer.entries()].filter(([, s]) => s === 'APPROVED').map(([u]) => u)
  const independentApprovalVerified = !hasChangeRequests && independentApprovers.length >= 1

  return {
    ok: true,
    status: 'updated',
    actor,
    prNumber,
    baseBranch,
    previousHeadSha: expectedHeadSha,
    headSha: newHeadSha,
    baseSha: upstreamBaseSha,
    mergeParents,
    reviewedFilesCount: postFiles.length,
    reviewedFilesPreserved: true,
    requiredCheck: postRuleset.requiredCheck,
    checkConclusion,
    rulesetEnforced: postRuleset.enforced,
    bypassCount: postRuleset.bypassCount,
    independentApprovers,
    independentApprovalVerified,
    requiresIndependentReapproval: !independentApprovalVerified,
    updated: true,
  }
}

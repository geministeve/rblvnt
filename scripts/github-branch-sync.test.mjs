import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import {
  RULESET_MAIN_SPEC,
  RULESET_WORKER_SPEC,
} from './release-bootstrap-specs.mjs'
import {
  syncForkBranchFastForward,
  updateStalePullRequestBranch,
} from './github-branch-sync.mjs'

const UPSTREAM_MAIN_SHA = '369dfab9ac543e804d5883ff1116e9a517677960'
const UPSTREAM_WORKER_SHA = '7d922cd08fb26c2607ad1537294119e276f555fd'
const STALE_FORK_MAIN_SHA = '1f10df9e593cf74119efa447b1e84e0061690515'
const STALE_FORK_WORKER_SHA = '7c2cdc906f81fad60e7b8dd3638e3e5ee056f8c1'
const PR_OLD_HEAD_SHA = 'f2f49ae1480c0bca90dfba8f1a1c790a1976028e'
const PR_NEW_MERGE_SHA = '02d519be8cd4b1148c894d2da8a87c695acb2ee0'
const TEST_STEVE_TOKEN = 'test-steve-fork-scoped-token-0123456789'

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

async function startMockGitHub(overrides = {}) {
  const state = {
    authenticatedUser: 'geministeve',
    upstreamHeads: {
      main: UPSTREAM_MAIN_SHA,
      'rblvnt.agents': UPSTREAM_WORKER_SHA,
    },
    forkHeads: {
      main: STALE_FORK_MAIN_SHA,
      'rblvnt.agents': STALE_FORK_WORKER_SHA,
    },
    forkAheadBy: 0,
    forkBehindBy: 5,
    forkCompareStatus: 'behind',
    pr: {
      number: 60,
      state: 'open',
      mergeable: true,
      user: { login: 'geministeve' },
      head: { sha: PR_OLD_HEAD_SHA, repo: { full_name: 'geministeve/rblvnt' } },
      base: { ref: 'main', sha: STALE_FORK_MAIN_SHA },
    },
    prBehindBy: 3,
    prFilesPre: [
      { filename: 'scripts/release-runner-cli.mjs', sha: 'bdfa7540895120cd0a8834c934366b29756728b1', status: 'added' },
      { filename: 'scripts/release-runner-cli.test.mjs', sha: 'b31c451d409652441ddad6b987d3b393b8c1559d', status: 'added' },
    ],
    prFilesPost: null, // defaults to identical prFilesPre unless overridden
    mergeParentsPost: [PR_OLD_HEAD_SHA, UPSTREAM_MAIN_SHA],
    rulesetDetails: {
      '30636137': { ...RULESET_MAIN_SPEC, id: 30636137 },
      '30636166': { ...RULESET_WORKER_SPEC, id: 30636166 },
    },
    postCheckConclusion: 'success',
    reviews: [
      // Prior approval on old head (stale after update-branch!)
      { user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR_OLD_HEAD_SHA },
    ],
    mergeUpstreamCalls: [],
    updateBranchCalls: [],
    ...overrides,
  }

  let prUpdated = false

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    const p = u.pathname
    const m = (req.method || 'GET').toUpperCase()
    const raw = await readBody(req)
    const send = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(body))
    }

    if (m === 'GET' && p === '/user') {
      return send(200, { login: state.authenticatedUser })
    }
    if (m === 'GET' && p.startsWith('/repos/rebelventures/rblvnt/git/ref/heads/')) {
      const br = decodeURIComponent(p.slice('/repos/rebelventures/rblvnt/git/ref/heads/'.length))
      return state.upstreamHeads[br] ? send(200, { object: { sha: state.upstreamHeads[br] } }) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p.startsWith('/repos/geministeve/rblvnt/git/ref/heads/')) {
      const br = decodeURIComponent(p.slice('/repos/geministeve/rblvnt/git/ref/heads/'.length))
      return state.forkHeads[br] ? send(200, { object: { sha: state.forkHeads[br] } }) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p.startsWith('/repos/rebelventures/rblvnt/compare/')) {
      if (p.includes(PR_OLD_HEAD_SHA)) {
        return send(200, { ahead_by: 1, behind_by: state.prBehindBy, status: state.prBehindBy > 0 ? 'diverged' : 'ahead' })
      }
      const same = p.endsWith(`:${state.upstreamHeads.main}`) || p.endsWith(`:${state.upstreamHeads['rblvnt.agents']}`)
      if (same && state.forkAheadBy === 0) {
        return send(200, { ahead_by: 0, behind_by: 0, status: 'identical' })
      }
      return send(200, { ahead_by: state.forkAheadBy, behind_by: state.forkBehindBy, status: state.forkCompareStatus })
    }
    if (m === 'POST' && p === '/repos/geministeve/rblvnt/merge-upstream') {
      const body = JSON.parse(raw || '{}')
      state.mergeUpstreamCalls.push(body)
      state.forkHeads[body.branch] = state.upstreamHeads[body.branch]
      return send(200, { merge_type: 'fast-forward', base_branch: `rebelventures:${body.branch}` })
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/rulesets') {
      return send(200, Object.values(state.rulesetDetails).map(r => ({ id: r.id, name: r.name, enforcement: r.enforcement })))
    }
    if (m === 'GET' && p.match(/^\/repos\/rebelventures\/rblvnt\/rulesets\/\d+$/)) {
      const id = p.split('/').pop()
      return state.rulesetDetails[id] ? send(200, state.rulesetDetails[id]) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/pulls/60') {
      return send(200, state.pr)
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/pulls/60/files') {
      const files = prUpdated && state.prFilesPost ? state.prFilesPost : state.prFilesPre
      return send(200, files)
    }
    if (m === 'PUT' && p === '/repos/rebelventures/rblvnt/pulls/60/update-branch') {
      const body = JSON.parse(raw || '{}')
      state.updateBranchCalls.push(body)
      if (body.expected_head_sha !== state.pr.head.sha) {
        return send(422, { message: 'expected_head_sha mismatch' })
      }
      prUpdated = true
      state.pr = { ...state.pr, head: { ...state.pr.head, sha: PR_NEW_MERGE_SHA } }
      return send(202, { message: 'Updating pull request branch.' })
    }
    if (m === 'GET' && p === `/repos/geministeve/rblvnt/git/commits/${PR_NEW_MERGE_SHA}`) {
      return send(200, {
        sha: PR_NEW_MERGE_SHA,
        parents: state.mergeParentsPost.map(sha => ({ sha })),
      })
    }
    if (m === 'GET' && p === `/repos/rebelventures/rblvnt/commits/${PR_NEW_MERGE_SHA}/check-runs`) {
      return send(200, {
        check_runs: [
          {
            id: 9001,
            name: state.pr.base.ref === 'rblvnt.agents' ? 'worker-tests' : 'main-tests',
            status: 'completed',
            conclusion: state.postCheckConclusion,
            head_sha: PR_NEW_MERGE_SHA,
          },
        ],
      })
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/pulls/60/reviews') {
      return send(200, state.reviews)
    }

    return send(404, { message: `Unhandled mock route ${m} ${p}` })
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const baseUrl = `http://127.0.0.1:${server.address().port}`
  return {
    baseUrl,
    state,
    close: () => new Promise(resolve => {
      server.close(() => resolve())
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections()
    }),
  }
}

test('#524 fast-forward fork sync succeeds cleanly for main and rblvnt.agents and is a no-op when already synced', async () => {
  const mock = await startMockGitHub()
  try {
    const mainRes = await syncForkBranchFastForward({
      branch: 'main',
      token: TEST_STEVE_TOKEN,
      expectedUpstreamSha: UPSTREAM_MAIN_SHA,
      expectedForkSha: STALE_FORK_MAIN_SHA,
      apiBase: mock.baseUrl,
    })
    assert.equal(mainRes.ok, true)
    assert.equal(mainRes.status, 'fast_forwarded')
    assert.equal(mainRes.actor, 'geministeve')
    assert.equal(mainRes.headSha, UPSTREAM_MAIN_SHA)
    assert.equal(mainRes.synced, true)

    const workerRes = await syncForkBranchFastForward({
      branch: 'rblvnt.agents',
      token: TEST_STEVE_TOKEN,
      expectedUpstreamSha: UPSTREAM_WORKER_SHA,
      expectedForkSha: STALE_FORK_WORKER_SHA,
      apiBase: mock.baseUrl,
    })
    assert.equal(workerRes.ok, true)
    assert.equal(workerRes.status, 'fast_forwarded')
    assert.equal(workerRes.headSha, UPSTREAM_WORKER_SHA)
    assert.equal(mock.state.mergeUpstreamCalls.length, 2)

    // Repeat when already synced -> zero writes
    const noopRes = await syncForkBranchFastForward({
      branch: 'main',
      token: TEST_STEVE_TOKEN,
      apiBase: mock.baseUrl,
    })
    assert.equal(noopRes.status, 'already_synced')
    assert.equal(noopRes.synced, false)
    assert.equal(mock.state.mergeUpstreamCalls.length, 2)
  } finally {
    await mock.close()
  }
})

test('#524 fork sync refuses diverged forks, shared identities, disallowed branches, wrong expected SHAs, and unsafe URLs', async () => {
  const mock = await startMockGitHub({ forkAheadBy: 1, forkBehindBy: 2, forkCompareStatus: 'diverged' })
  try {
    // 1. Diverged fork refused with zero writes / zero force pushes
    await assert.rejects(
      () => syncForkBranchFastForward({ branch: 'main', token: TEST_STEVE_TOKEN, apiBase: mock.baseUrl }),
      err => err.code === 'FORK_DIVERGED' && !err.message.includes(TEST_STEVE_TOKEN)
    )
    assert.equal(mock.state.mergeUpstreamCalls.length, 0)

    // 2. Shared / non-Steve identity refused fail-closed
    mock.state.forkAheadBy = 0
    mock.state.forkCompareStatus = 'behind'
    mock.state.authenticatedUser = 'rebelventures'
    await assert.rejects(
      () => syncForkBranchFastForward({ branch: 'main', token: TEST_STEVE_TOKEN, apiBase: mock.baseUrl }),
      err => err.code === 'IDENTITY_MISMATCH'
    )
    mock.state.authenticatedUser = 'geministeve'

    // 3. Disallowed branch (data) refused
    await assert.rejects(
      () => syncForkBranchFastForward({ branch: 'data', token: TEST_STEVE_TOKEN, apiBase: mock.baseUrl }),
      err => err.code === 'INVALID_BRANCH'
    )

    // 4. Mismatched expected SHA refused before any write
    await assert.rejects(
      () => syncForkBranchFastForward({
        branch: 'main',
        token: TEST_STEVE_TOKEN,
        expectedUpstreamSha: '11'.repeat(20),
        apiBase: mock.baseUrl,
      }),
      err => err.code === 'EXPECTED_SHA_MISMATCH'
    )

    // 5. Non-loopback insecure HTTP URL refused
    await assert.rejects(
      () => syncForkBranchFastForward({ branch: 'main', token: TEST_STEVE_TOKEN, apiBase: 'http://api.github.com' }),
      err => err.code === 'UNSAFE_URL'
    )
    assert.equal(mock.state.mergeUpstreamCalls.length, 0)
  } finally {
    await mock.close()
  }
})

test('#524 stale PR update merges upstream cleanly, preserves reviewed files, verifies fresh CI, and enforces independent reapproval gate', async () => {
  const mock = await startMockGitHub()
  try {
    // Self-approval on new head MUST be ignored; stale approval on old head MUST require reapproval
    mock.state.reviews.push({ user: { login: 'geministeve' }, state: 'APPROVED', commit_id: PR_NEW_MERGE_SHA })

    const res = await updateStalePullRequestBranch({
      prNumber: 60,
      expectedHeadSha: PR_OLD_HEAD_SHA,
      expectedBaseSha: UPSTREAM_MAIN_SHA,
      token: TEST_STEVE_TOKEN,
      apiBase: mock.baseUrl,
    })

    assert.equal(res.ok, true)
    assert.equal(res.status, 'updated')
    assert.equal(res.actor, 'geministeve')
    assert.equal(res.previousHeadSha, PR_OLD_HEAD_SHA)
    assert.equal(res.headSha, PR_NEW_MERGE_SHA)
    assert.deepEqual(res.mergeParents, [PR_OLD_HEAD_SHA, UPSTREAM_MAIN_SHA])
    assert.equal(res.reviewedFilesCount, 2)
    assert.equal(res.reviewedFilesPreserved, true)
    assert.equal(res.requiredCheck, 'main-tests')
    assert.equal(res.checkConclusion, 'success')
    assert.equal(res.rulesetEnforced, true)
    assert.equal(res.bypassCount, 0)
    assert.equal(res.independentApprovalVerified, false)
    assert.equal(res.requiresIndependentReapproval, true)
    assert.equal(mock.state.updateBranchCalls.length, 1)
    assert.equal(mock.state.updateBranchCalls[0].expected_head_sha, PR_OLD_HEAD_SHA)
  } finally {
    await mock.close()
  }

  // Independent reviewer approval on new merge head satisfies independentApprovalVerified
  const mockApproved = await startMockGitHub({
    reviews: [
      { user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR_OLD_HEAD_SHA },
      { user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR_NEW_MERGE_SHA },
    ],
  })
  try {
    const res = await updateStalePullRequestBranch({
      prNumber: 60,
      expectedHeadSha: PR_OLD_HEAD_SHA,
      expectedBaseSha: UPSTREAM_MAIN_SHA,
      token: TEST_STEVE_TOKEN,
      apiBase: mockApproved.baseUrl,
    })
    assert.equal(res.independentApprovalVerified, true)
    assert.equal(res.requiresIndependentReapproval, false)
    assert.deepEqual(res.independentApprovers, ['rebelventures'])
  } finally {
    await mockApproved.close()
  }
})

test('#524 stale PR update fails closed on expected-head drift, conflicts, wrong PR owner, file mutation, rebase, Ruleset bypass, or failed CI', async () => {
  // 1. Pre-write rejections (zero update-branch writes)
  const mockPre = await startMockGitHub()
  try {
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: '99'.repeat(20), token: TEST_STEVE_TOKEN, apiBase: mockPre.baseUrl }),
      err => err.code === 'EXPECTED_HEAD_MISMATCH'
    )

    mockPre.state.pr.mergeable = false
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: PR_OLD_HEAD_SHA, token: TEST_STEVE_TOKEN, apiBase: mockPre.baseUrl }),
      err => err.code === 'PR_MERGE_CONFLICT'
    )
    mockPre.state.pr.mergeable = true

    mockPre.state.pr.user.login = 'rebelventures'
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: PR_OLD_HEAD_SHA, token: TEST_STEVE_TOKEN, apiBase: mockPre.baseUrl }),
      err => err.code === 'PR_OWNER_MISMATCH'
    )
    mockPre.state.pr.user.login = 'geministeve'

    mockPre.state.rulesetDetails['30636137'] = { ...RULESET_MAIN_SPEC, id: 30636137, bypass_actors: [{ actor_id: 1 }] }
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: PR_OLD_HEAD_SHA, token: TEST_STEVE_TOKEN, apiBase: mockPre.baseUrl }),
      err => err.code === 'RULESET_BYPASS_DETECTED'
    )
    assert.equal(mockPre.state.updateBranchCalls.length, 0)
  } finally {
    await mockPre.close()
  }

  // 2. Post-update rejection: unexpected reviewed-file blob mutation
  const mockMutated = await startMockGitHub({
    prFilesPost: [
      { filename: 'scripts/release-runner-cli.mjs', sha: '0000000000000000000000000000000000000000', status: 'added' },
      { filename: 'scripts/release-runner-cli.test.mjs', sha: 'b31c451d409652441ddad6b987d3b393b8c1559d', status: 'added' },
    ],
  })
  try {
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: PR_OLD_HEAD_SHA, token: TEST_STEVE_TOKEN, apiBase: mockMutated.baseUrl }),
      err => err.code === 'REVIEWED_FILES_CHANGED'
    )
  } finally {
    await mockMutated.close()
  }

  // 3. Post-update rejection: rebased / single-parent commit instead of 2-parent merge
  const mockRebased = await startMockGitHub({ mergeParentsPost: [UPSTREAM_MAIN_SHA] })
  try {
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: PR_OLD_HEAD_SHA, token: TEST_STEVE_TOKEN, apiBase: mockRebased.baseUrl }),
      err => err.code === 'INVALID_MERGE_COMMIT'
    )
  } finally {
    await mockRebased.close()
  }

  // 4. Post-update rejection: failed fresh CI check on new head
  const mockBadCi = await startMockGitHub({ postCheckConclusion: 'failure' })
  try {
    await assert.rejects(
      () => updateStalePullRequestBranch({ prNumber: 60, expectedHeadSha: PR_OLD_HEAD_SHA, token: TEST_STEVE_TOKEN, apiBase: mockBadCi.baseUrl }),
      err => err.code === 'CI_NOT_GREEN'
    )
  } finally {
    await mockBadCi.close()
  }
})

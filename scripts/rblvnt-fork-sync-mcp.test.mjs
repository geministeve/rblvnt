import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import path from 'node:path'
import readline from 'node:readline'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  RULESET_MAIN_SPEC,
  RULESET_WORKER_SPEC,
} from './release-bootstrap-specs.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const MCP_SERVER_PATH = path.join(SCRIPTS_DIR, 'rblvnt-fork-sync-mcp.mjs')

const UPSTREAM_MAIN_SHA = '369dfab9ac543e804d5883ff1116e9a517677960'
const UPSTREAM_WORKER_SHA = '7d922cd08fb26c2607ad1537294119e276f555fd'
const STALE_FORK_MAIN_SHA = '1f10df9e593cf74119efa447b1e84e0061690515'
const STALE_FORK_WORKER_SHA = '7c2cdc906f81fad60e7b8dd3638e3e5ee056f8c1'
const PR_OLD_HEAD_SHA = 'f2f49ae1480c0bca90dfba8f1a1c790a1976028e'
const PR_NEW_MERGE_SHA = '02d519be8cd4b1148c894d2da8a87c695acb2ee0'
const TEST_PAT = 'test-stevesync-public-repo-token-0123456789'

function omitBypassActors(spec, id) {
  const { bypass_actors: _omitted, ...rest } = spec
  return { ...rest, id }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

async function startIsolatedGitHubFixture() {
  const state = {
    githubCalls: 0,
    upstreamHeads: { main: UPSTREAM_MAIN_SHA, 'rblvnt.agents': UPSTREAM_WORKER_SHA },
    forkHeads: { main: STALE_FORK_MAIN_SHA, 'rblvnt.agents': STALE_FORK_WORKER_SHA },
    forkAheadBy: 0,
    forkBehindBy: 4,
    pr: {
      number: 61,
      state: 'open',
      mergeable: true,
      user: { login: 'geministeve' },
      head: { sha: PR_OLD_HEAD_SHA, repo: { full_name: 'geministeve/rblvnt' } },
      base: { ref: 'main', sha: STALE_FORK_MAIN_SHA },
    },
    prFiles: [
      { filename: 'scripts/github-branch-sync.mjs', sha: '11'.repeat(20), status: 'added' },
      { filename: 'scripts/rblvnt-fork-sync-mcp.mjs', sha: '22'.repeat(20), status: 'added' },
    ],
    // Simulate GitHub REST API redaction of bypass_actors for non-admin public_repo token (#534)
    rulesetDetails: {
      '30636137': omitBypassActors(RULESET_MAIN_SPEC, 30636137),
      '30636166': omitBypassActors(RULESET_WORKER_SPEC, 30636166),
    },
    delayedHeadReadsAfterPut: 2,
    checkRunTimeline: [
      { status: 'queued', conclusion: null },
      { status: 'completed', conclusion: 'success' },
    ],
    reviews: [
      { user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR_OLD_HEAD_SHA },
      // Self-approval on new head MUST be ignored!
      { user: { login: 'geministeve' }, state: 'APPROVED', commit_id: PR_NEW_MERGE_SHA },
    ],
    mergeUpstreamCalls: [],
    updateBranchCalls: [],
    checkRunCalls: 0,
  }

  let putAccepted = false
  let postPutReads = 0
  let headAdvanced = false

  const server = http.createServer(async (req, res) => {
    state.githubCalls += 1
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    const p = u.pathname
    const m = (req.method || 'GET').toUpperCase()
    const raw = await readBody(req)
    const send = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(body))
    }

    if (req.headers.authorization !== `Bearer ${TEST_PAT}`) {
      return send(401, { message: 'Bad credentials' })
    }
    if (m === 'GET' && p === '/user') return send(200, { login: 'geministeve' })
    if (m === 'GET' && p.startsWith('/repos/rebelventures/rblvnt/git/ref/heads/')) {
      const br = decodeURIComponent(p.slice('/repos/rebelventures/rblvnt/git/ref/heads/'.length))
      return state.upstreamHeads[br] ? send(200, { object: { sha: state.upstreamHeads[br] } }) : send(404, {})
    }
    if (m === 'GET' && p.startsWith('/repos/geministeve/rblvnt/git/ref/heads/')) {
      const br = decodeURIComponent(p.slice('/repos/geministeve/rblvnt/git/ref/heads/'.length))
      return state.forkHeads[br] ? send(200, { object: { sha: state.forkHeads[br] } }) : send(404, {})
    }
    if (m === 'GET' && p.startsWith('/repos/rebelventures/rblvnt/compare/')) {
      if (p.includes(PR_OLD_HEAD_SHA)) return send(200, { ahead_by: 1, behind_by: 3, status: 'diverged' })
      if (p.includes(PR_NEW_MERGE_SHA)) return send(200, { ahead_by: 1, behind_by: 0, status: 'ahead' })
      const same = p.endsWith(`:${state.upstreamHeads.main}`) || p.endsWith(`:${state.upstreamHeads['rblvnt.agents']}`)
      if (same && state.forkAheadBy === 0) return send(200, { ahead_by: 0, behind_by: 0, status: 'identical' })
      return send(200, {
        ahead_by: state.forkAheadBy,
        behind_by: state.forkBehindBy,
        status: state.forkAheadBy > 0 ? 'diverged' : 'behind',
      })
    }
    if (m === 'POST' && p === '/repos/geministeve/rblvnt/merge-upstream') {
      const body = JSON.parse(raw || '{}')
      state.mergeUpstreamCalls.push(body)
      state.forkHeads[body.branch] = state.upstreamHeads[body.branch]
      return send(200, { merge_type: 'fast-forward' })
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/rulesets') {
      return send(200, Object.values(state.rulesetDetails).map(r => ({ id: r.id, name: r.name, enforcement: r.enforcement })))
    }
    if (m === 'GET' && p.match(/^\/repos\/rebelventures\/rblvnt\/rulesets\/\d+$/)) {
      const id = p.split('/').pop()
      return state.rulesetDetails[id] ? send(200, state.rulesetDetails[id]) : send(404, {})
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/pulls/61') {
      if (putAccepted && !headAdvanced) {
        postPutReads += 1
        if (postPutReads > state.delayedHeadReadsAfterPut) {
          headAdvanced = true
          state.pr = { ...state.pr, head: { ...state.pr.head, sha: PR_NEW_MERGE_SHA } }
        }
      }
      return send(200, state.pr)
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/pulls/61/files') {
      return send(200, state.prFiles)
    }
    if (m === 'PUT' && p === '/repos/rebelventures/rblvnt/pulls/61/update-branch') {
      const body = JSON.parse(raw || '{}')
      state.updateBranchCalls.push(body)
      if (body.expected_head_sha !== state.pr.head.sha) return send(422, { message: 'expected_head_sha mismatch' })
      putAccepted = true
      return send(202, { message: 'Updating pull request branch.' })
    }
    if (m === 'GET' && p === `/repos/geministeve/rblvnt/git/commits/${PR_NEW_MERGE_SHA}`) {
      return send(200, { sha: PR_NEW_MERGE_SHA, parents: [{ sha: PR_OLD_HEAD_SHA }, { sha: UPSTREAM_MAIN_SHA }] })
    }
    if (m === 'GET' && p === `/repos/rebelventures/rblvnt/commits/${PR_NEW_MERGE_SHA}/check-runs`) {
      const idx = Math.min(state.checkRunCalls, state.checkRunTimeline.length - 1)
      state.checkRunCalls += 1
      const entry = state.checkRunTimeline[idx]
      return send(200, {
        check_runs: [{
          id: 9100 + state.checkRunCalls,
          name: 'main-tests',
          status: entry.status,
          conclusion: entry.conclusion,
          head_sha: PR_NEW_MERGE_SHA,
        }],
      })
    }
    if (m === 'GET' && p === '/repos/rebelventures/rblvnt/pulls/61/reviews') {
      return send(200, state.reviews)
    }
    return send(404, { message: `Unhandled ${m} ${p}` })
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  return {
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    state,
    advanceHeadNow: () => {
      headAdvanced = true
      state.pr = { ...state.pr, head: { ...state.pr.head, sha: PR_NEW_MERGE_SHA } }
    },
    close: () => new Promise(resolve => {
      server.close(() => resolve())
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections()
    }),
  }
}

function startMcpClient(env) {
  const child = spawn(process.execPath, [MCP_SERVER_PATH], {
    env: { PATH: process.env.PATH || '', ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  const rl = readline.createInterface({ input: child.stdout })
  const pending = new Map()
  let nextId = 1

  rl.on('line', line => {
    const trimmed = line.trim()
    if (!trimmed) return
    const msg = JSON.parse(trimmed)
    const waiter = pending.get(msg.id)
    if (waiter) {
      pending.delete(msg.id)
      waiter.resolve(msg)
    }
  })

  const request = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++
    const timer = setTimeout(() => {
      pending.delete(id)
      reject(new Error(`MCP request ${method} timed out`))
    }, 8000)
    pending.set(id, {
      resolve: msg => {
        clearTimeout(timer)
        resolve(msg)
      },
    })
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
  })

  const callTool = async (name, args = {}) => {
    const resp = await request('tools/call', { name, arguments: args })
    assert.ok(resp.result && Array.isArray(resp.result.content), `Unexpected MCP tools/call response for ${name}`)
    return {
      isError: Boolean(resp.result.isError),
      payload: JSON.parse(resp.result.content[0].text),
    }
  }

  const close = () => new Promise((resolve, reject) => {
    rl.close()
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error('MCP child close timeout'))
    }, 5000)
    child.once('exit', (code, signal) => {
      clearTimeout(timer)
      resolve({ code, signal })
    })
    child.stdin.end()
  })

  return { request, callTool, close }
}

test('#524 local stdio MCP server fails closed with missing_credential before any GitHub call when GITHUB_PAT is unset', async () => {
  const mock = await startIsolatedGitHubFixture()
  let client = null
  try {
    client = startMcpClient({ GITHUB_API_BASE: mock.baseUrl })
    const init = await client.request('initialize', {})
    assert.equal(init.result.serverInfo.name, 'rblvnt-fork-sync')

    const listed = await client.request('tools/list', {})
    assert.deepEqual(
      listed.result.tools.map(t => t.name),
      ['sync_fork_branch', 'update_pr_branch', 'verify_pr_branch_update']
    )

    const preview = await client.callTool('sync_fork_branch', { branch: 'main' })
    assert.equal(preview.isError, true)
    assert.deepEqual(preview.payload, { error: 'missing_credential' })
    assert.equal(mock.state.githubCalls, 0, 'Must make zero GitHub calls when GITHUB_PAT is missing')

    const exit = await client.close()
    client = null
    assert.equal(exit.code, 0)
    assert.equal(exit.signal, null)
  } finally {
    if (client) await client.close()
    await mock.close()
  }
})

test('#524/#534 local stdio MCP server demonstrates isolated fast-forward fork sync, stale PR update with redacted bypass_actors, resumable CI verification, and independent reapproval', async () => {
  const mock = await startIsolatedGitHubFixture()
  let client = null
  try {
    client = startMcpClient({ GITHUB_PAT: TEST_PAT, GITHUB_API_BASE: mock.baseUrl })
    await client.request('initialize', {})

    // 1. Fork fast-forward preview + exact-SHA fast-forward sync (main & rblvnt.agents)
    const mainPreview = await client.callTool('sync_fork_branch', { branch: 'main' })
    assert.equal(mainPreview.isError, false)
    assert.equal(mainPreview.payload.status, 'preview')
    assert.equal(mainPreview.payload.updated, false)
    assert.equal(mainPreview.payload.forkSha, STALE_FORK_MAIN_SHA)
    assert.equal(mainPreview.payload.upstreamSha, UPSTREAM_MAIN_SHA)
    assert.equal(mock.state.mergeUpstreamCalls.length, 0)

    // Partial SHA args rejected fail-closed
    const badArgs = await client.callTool('sync_fork_branch', { branch: 'main', expectedForkSha: STALE_FORK_MAIN_SHA })
    assert.equal(badArgs.isError, true)
    assert.equal(badArgs.payload.error, 'INVALID_ARGS')

    const mainSync = await client.callTool('sync_fork_branch', {
      branch: 'main',
      expectedForkSha: mainPreview.payload.forkSha,
      expectedUpstreamSha: mainPreview.payload.upstreamSha,
    })
    assert.equal(mainSync.isError, false)
    assert.equal(mainSync.payload.status, 'fast_forwarded')
    assert.equal(mainSync.payload.updated, true)
    assert.equal(mainSync.payload.headSha, UPSTREAM_MAIN_SHA)

    const workerPreview = await client.callTool('sync_fork_branch', { branch: 'rblvnt.agents' })
    const workerSync = await client.callTool('sync_fork_branch', {
      branch: 'rblvnt.agents',
      expectedForkSha: workerPreview.payload.forkSha,
      expectedUpstreamSha: workerPreview.payload.upstreamSha,
    })
    assert.equal(workerSync.isError, false)
    assert.equal(workerSync.payload.status, 'fast_forwarded')
    assert.equal(workerSync.payload.headSha, UPSTREAM_WORKER_SHA)
    assert.equal(mock.state.mergeUpstreamCalls.length, 2)

    // 2. Stale PR preview with redacted bypass_actors (#534) -> 0 PUTs
    const prPreview = await client.callTool('update_pr_branch', { prNumber: 61 })
    assert.equal(prPreview.isError, false)
    assert.equal(prPreview.payload.status, 'preview')
    assert.equal(prPreview.payload.updated, false)
    assert.equal(prPreview.payload.headSha, PR_OLD_HEAD_SHA)
    assert.equal(prPreview.payload.bypassActorsVisibility, 'redacted_unverified')
    assert.equal(prPreview.payload.bypassCount, null)
    assert.equal(prPreview.payload.releaseProtectionVerified, false)
    assert.equal(prPreview.payload.requiresMaintainerProtectionCheck, true)
    assert.equal(mock.state.updateBranchCalls.length, 0)

    // 3. Stale PR update -> delayed 202 returns update_pending (1 PUT total)
    const firstUpdate = await client.callTool('update_pr_branch', {
      prNumber: 61,
      expectedHeadSha: prPreview.payload.headSha,
      expectedBaseSha: prPreview.payload.baseSha,
      maxHeadPolls: 1,
      maxCiPolls: 1,
      pollIntervalMs: 0,
    })
    assert.equal(firstUpdate.isError, false)
    assert.equal(firstUpdate.payload.status, 'update_pending')
    assert.equal(firstUpdate.payload.pending, true)
    assert.equal(firstUpdate.payload.writeAccepted, true)
    assert.equal(mock.state.updateBranchCalls.length, 1)

    // 4. Read-only resume -> head settles, CI queued -> ci_pending (still 1 PUT total!)
    mock.advanceHeadNow()
    const secondCheck = await client.callTool('verify_pr_branch_update', {
      ...firstUpdate.payload.resumeContext,
      maxHeadPolls: 1,
      maxCiPolls: 1,
      pollIntervalMs: 0,
    })
    assert.equal(secondCheck.isError, false)
    assert.equal(secondCheck.payload.status, 'ci_pending')
    assert.equal(secondCheck.payload.reviewedFilesPreserved, true)
    assert.equal(secondCheck.payload.bypassActorsVisibility, 'redacted_unverified')
    assert.equal(secondCheck.payload.releaseProtectionVerified, false)
    assert.equal(secondCheck.payload.requiresMaintainerProtectionCheck, true)
    assert.equal(secondCheck.payload.independentApprovalVerified, false)
    assert.equal(secondCheck.payload.requiresIndependentReapproval, true)
    assert.equal(mock.state.updateBranchCalls.length, 1)

    // 5. Read-only resume -> CI passes green -> ok: true, still requires independent reapproval & maintainer bypass check
    const thirdCheck = await client.callTool('verify_pr_branch_update', {
      ...secondCheck.payload.resumeContext,
      maxHeadPolls: 1,
      maxCiPolls: 1,
      pollIntervalMs: 0,
    })
    assert.equal(thirdCheck.isError, false)
    assert.equal(thirdCheck.payload.ok, true)
    assert.equal(thirdCheck.payload.status, 'updated')
    assert.equal(thirdCheck.payload.headSha, PR_NEW_MERGE_SHA)
    assert.equal(thirdCheck.payload.reviewedFilesPreserved, true)
    assert.equal(thirdCheck.payload.ciState, 'passed')
    assert.equal(thirdCheck.payload.checkConclusion, 'success')
    assert.equal(thirdCheck.payload.releaseProtectionVerified, false)
    assert.equal(thirdCheck.payload.requiresMaintainerProtectionCheck, true)
    assert.equal(thirdCheck.payload.independentApprovalVerified, false)
    assert.equal(thirdCheck.payload.requiresIndependentReapproval, true)

    // 6. Independent reviewer approves new head -> independentApprovalVerified flips true (still 1 PUT total!)
    mock.state.reviews.push({ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR_NEW_MERGE_SHA })
    const approvedCheck = await client.callTool('verify_pr_branch_update', {
      ...secondCheck.payload.resumeContext,
      maxHeadPolls: 1,
      maxCiPolls: 1,
      pollIntervalMs: 0,
    })
    assert.equal(approvedCheck.payload.independentApprovalVerified, true)
    assert.equal(approvedCheck.payload.requiresIndependentReapproval, false)
    assert.deepEqual(approvedCheck.payload.independentApprovers, ['rebelventures'])
    assert.equal(mock.state.updateBranchCalls.length, 1)

    // Zero token leakage across all MCP responses
    assert.ok(!JSON.stringify([mainPreview, mainSync, prPreview, firstUpdate, secondCheck, thirdCheck, approvedCheck]).includes(TEST_PAT))

    const exit = await client.close()
    client = null
    assert.equal(exit.code, 0)
    assert.equal(exit.signal, null)
  } finally {
    if (client) await client.close()
    await mock.close()
  }
})

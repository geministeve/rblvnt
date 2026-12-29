import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import {
  MAX_BYPASS_EVIDENCE_TTL_MS,
} from './release-dispatcher.mjs'
import {
  TRUSTED_RUNNER_FILES,
  computeTrustedCodeManifest,
} from './release-runner.mjs'
import {
  ReleaseIdentityStore,
  signRequestEnvelope,
} from './release-identities.mjs'
import {
  GitHubReleaseAdapter,
  computeWorkerBundleDigest,
  computeRulesetVersionRecord,
} from './release-adapters.mjs'
import {
  RULESET_MAIN_SPEC,
  RULESET_WORKER_SPEC,
} from './release-bootstrap-specs.mjs'
import { startReleaseRunnerCli } from './release-runner-cli.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')
const IS_WINDOWS = process.platform === 'win32'

const HEAD_SHA = 'a1'.repeat(20)
const BASE_SHA = 'c3'.repeat(20)
const INTEGRATION_SHA = 'e5'.repeat(20)
const MERGE_SHA = 'f6'.repeat(20)
const REVERT_COMMIT_SHA = '19'.repeat(20)
const REVERT_INTEGRATION_SHA = '2a'.repeat(20)
const REVERT_MERGE_SHA = '3b'.repeat(20)
const PREV_WORKER_SHA = '45'.repeat(20)
const PINNED_RUNNER_COMMIT = 'a000702516a5f9f583b97adaa33a0b5b3fac2ba2'
const PREV_WORKER_VERSION = 'abdf7df5-2eba-417b-8e7c-e85ae948d91a'
const NEW_WORKER_VERSION = 'cc33dd44-ee55-44ff-88aa-112233445566'
const PINNED_CF_ACCOUNT_ID = 'acct-549-test-001'
const PINNED_CF_TOKEN_ID = 'cf-tok-549-deploy-001'
const FIXTURE_CF_WORKER_EDITOR_GROUP_ID = '11223344556677889900aabbccddeeff'
const FIXTURE_CF_WORKER_RESOURCE_KEY = 'com.cloudflare.edge.worker.script.rblvnt-agents'
const PINNED_RUNNER_APP_ID = '6434820'
const PINNED_RUNNER_INSTALLATION_ID = '198588985'
const PINNED_READER_APP_ID = '6434857'
const PINNED_READER_INSTALLATION_ID = '198590164'
const TEST_GH_READ_TOKEN = 'gh-ro-549-test-token-0123456789abcdef'
const TEST_CF_DEPLOY_TOKEN = 'cf-549-deploy-token-0123456789abcdef'
const TEST_CF_POLICY_VERIFIER_TOKEN = 'cf-549-ro-policy-verifier-9876543210fedcba'
const TEST_LAB_AUDIT_TOKEN = 'lab-549-audit-token-0123456789abcdef'

const SAMPLE_WRANGLER_SAFE = `{
  "name": "rblvnt-agents",
  "main": "worker.js",
  "d1_databases": [{ "binding": "OBS", "database_name": "rblvnt-observatory", "database_id": "358a8eb5-f8cb-42df-937a-c68c31be9ad9" }],
  "compatibility_date": "2026-12-18",
  "workers_dev": true,
  "preview_urls": false,
  "ai": { "binding": "AI" },
  "triggers": { "crons": [] },
  "vars": { "AI_BRIEF_ENABLED": "false" }
}`

const SAMPLE_MODULES_SAFE = {
  'worker.js': `import { labResearchQueue } from './lab-research-registry.js'
import { labCounts } from './lab-queue.js'
const cfg = { model:'openrouter/free', provider:{max_price:{prompt:0,completion:0,request:0}}, redirect:'error' }
export default { async fetch() { return Response.json({ ok: true, cfg, labResearchQueue, labCounts }) } }
`,
  'lab-research-registry.js': 'export function labResearchQueue() { return { counts: {} } }\n',
  'lab-queue.js': 'export function labCounts() { return { open: 0 } }\n',
}

const SAMPLE_ARTIFACT_DIGEST = computeWorkerBundleDigest({
  wranglerJsonc: SAMPLE_WRANGLER_SAFE,
  modules: SAMPLE_MODULES_SAFE,
})

// Ephemeral distinct RSA keypairs generated at test runtime — zero static key material in repo.
const { privateKey: TEST_APP_PRIVATE_KEY_PEM } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})
const { privateKey: TEST_READER_PRIVATE_KEY_PEM } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-549-'))
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => fs.rmSync(dir, { recursive: true, force: true }))
}

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function listenOnLoopback(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address()
      resolve(`http://127.0.0.1:${addr.port}`)
    })
  })
}

function closeServer(server) {
  return new Promise(resolve => {
    server.close(() => resolve())
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections()
  })
}

function startCliProcess(cliScriptPath, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliScriptPath], {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdoutBuf = ''
    let stderrBuf = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`CLI startup timeout. stdout=${stdoutBuf} stderr=${stderrBuf}`))
    }, 10000)

    child.stdout.on('data', chunk => {
      stdoutBuf += chunk.toString('utf8')
      const idx = stdoutBuf.indexOf('\n')
      if (idx >= 0) {
        clearTimeout(timer)
        try {
          const info = JSON.parse(stdoutBuf.slice(0, idx))
          resolve({ child, info, getStderr: () => stderrBuf })
        } catch (err) {
          child.kill('SIGKILL')
          reject(err)
        }
      }
    })
    child.stderr.on('data', chunk => { stderrBuf += chunk.toString('utf8') })
    child.once('exit', code => {
      clearTimeout(timer)
      reject(new Error(`CLI exited prematurely with code ${code}: ${stderrBuf}`))
    })
  })
}

function stopCli(child) {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve({ code: child.exitCode, signal: child.signalCode })
      return
    }
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error('CLI shutdown timeout'))
    }, 5000)
    child.once('exit', (code, signal) => {
      clearTimeout(timer)
      resolve({ code, signal })
    })
    child.kill('SIGTERM')
  })
}

function assertChildSigtermExit(stopResult, label) {
  if (IS_WINDOWS) {
    assert.equal(stopResult.code, null, `${label}: Windows SIGTERM exit reports code null`)
    assert.equal(stopResult.signal, 'SIGTERM', `${label}: Windows SIGTERM exit reports signal SIGTERM`)
  } else {
    assert.equal(stopResult.code, 0, `${label}: POSIX CLI must exit cleanly with code 0`)
    assert.equal(stopResult.signal, null, `${label}: POSIX CLI must handle SIGTERM cleanly`)
  }
}

async function signedPost(runnerBaseUrl, pathname, credential, payload, nowIso, nonce = `nonce-${randomUUID()}`) {
  const rawBody = JSON.stringify(payload)
  const sig = signRequestEnvelope({
    credential,
    method: 'POST',
    path: pathname,
    body: rawBody,
    timestamp: nowIso,
    nonce,
  })
  const res = await fetch(`${runnerBaseUrl}${pathname}`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${credential}`,
      'Content-Type': 'application/json',
      'X-Release-Timestamp': nowIso,
      'X-Release-Nonce': nonce,
      'X-Release-Signature': sig,
    },
    body: rawBody,
  })
  return { status: res.status, json: await res.json() }
}

function makeRedactedRuleset(spec, id, updatedAt, { includeBypassActors = false, bypassActors = [] } = {}) {
  const rs = {
    id,
    name: spec.name,
    target: spec.target,
    enforcement: spec.enforcement,
    updated_at: updatedAt,
    conditions: JSON.parse(JSON.stringify(spec.conditions)),
    rules: JSON.parse(JSON.stringify(spec.rules)).map(r => {
      if (r.type === 'required_status_checks') {
        return {
          ...r,
          parameters: {
            ...r.parameters,
            required_status_checks: r.parameters.required_status_checks.map(c => ({
              ...c,
              integration_id: 15368,
            })),
          },
        }
      }
      return r
    }),
  }
  if (includeBypassActors) rs.bypass_actors = bypassActors
  return rs
}

/**
 * Realistic loopback mock mirroring post-MR01 GitHub Rulesets where the
 * least-privilege runner read token receives OMITTED bypass_actors (per #549),
 * exact updated_at timestamps, integration_id 15368, Cloudflare policy verification,
 * Worker /healthz + /mcp, Pages, revert PR workflow, and Lab audit receipts.
 */
async function startRedactedRulesetMockProviders(overrides = {}) {
  const nowMs = Date.now()
  const nowIso = new Date(nowMs).toISOString()
  const rulesetUpdatedAt = new Date(nowMs - 30 * 60 * 1000).toISOString()
  const baseCommitIso = new Date(nowMs - 10 * 60 * 1000).toISOString()
  const integCommitIso = new Date(nowMs - 8 * 60 * 1000).toISOString()
  const wfRunIso = new Date(nowMs - 5 * 60 * 1000).toISOString()
  const ghTokenExpiryIso = new Date(nowMs + 55 * 60 * 1000).toISOString()
  const cfTokenExpiryIso = new Date(nowMs + 30 * 24 * 60 * 60 * 1000).toISOString()

  const state = {
    nowMs,
    nowIso,
    rulesetUpdatedAt,
    pr: {
      number: 48,
      state: 'open',
      merged: false,
      merge_commit_sha: INTEGRATION_SHA,
      draft: false,
      mergeable: true,
      user: { login: 'geministeve' },
      head: { sha: HEAD_SHA },
      base: { ref: 'main', sha: BASE_SHA },
    },
    revertPr: null,
    revertPrReviews: [],
    revertPrChecks: [],
    ghInstallation: {
      id: Number(PINNED_RUNNER_INSTALLATION_ID),
      app_id: Number(PINNED_RUNNER_APP_ID),
      account: { login: 'rebelventures' },
      suspended_at: null,
      repository_selection: 'selected',
      permissions: { contents: 'write', pull_requests: 'write', checks: 'read', metadata: 'read' },
    },
    ghReaderInstallation: {
      id: Number(PINNED_READER_INSTALLATION_ID),
      app_id: Number(PINNED_READER_APP_ID),
      account: { login: 'rebelventures' },
      suspended_at: null,
      repository_selection: 'selected',
      permissions: { actions: 'read', checks: 'read', contents: 'read', metadata: 'read', pull_requests: 'read' },
    },
    branchHeads: {
      main: BASE_SHA,
      'rblvnt.agents': BASE_SHA,
      data: '35a0a1e1'.repeat(5),
    },
    reviews: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: HEAD_SHA }],
    // By default, bypass_actors is OMITTED exactly as GitHub REST API does for non-admin readers (#549).
    rulesetDetails: {
      '30636137': makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, rulesetUpdatedAt),
      '30636166': makeRedactedRuleset(RULESET_WORKER_SPEC, 30636166, rulesetUpdatedAt),
    },
    mainCheckConclusion: 'success',
    workerCheckConclusion: 'success',
    activeWorkerVersion: PREV_WORKER_VERSION,
    prevWorkerHealthzStatus: 200,
    prevWorkerHealthzSha: PREV_WORKER_SHA,
    newWorkerHealthzStatus: 200,
    newWorkerHealthzSha: HEAD_SHA,
    smokeMcpOk: true,
    mintedTokens: [],
    revokedTokens: [],
    workerUploads: [],
    workerDeployments: [],
    mergeCalls: [],
    revertPrCalls: [],
    revertMergeCalls: [],
    labAuditPosts: [],
    ...overrides,
  }

  const commits = {
    [BASE_SHA]: { sha: BASE_SHA, tree: { sha: '88'.repeat(20) }, parents: [], committer: { date: baseCommitIso } },
    [INTEGRATION_SHA]: {
      sha: INTEGRATION_SHA,
      tree: { sha: '77'.repeat(20) },
      parents: [{ sha: BASE_SHA }, { sha: HEAD_SHA }],
      committer: { date: integCommitIso },
    },
    [MERGE_SHA]: {
      sha: MERGE_SHA,
      tree: { sha: '99'.repeat(20) },
      parents: [{ sha: BASE_SHA }, { sha: HEAD_SHA }],
      committer: { date: wfRunIso },
    },
    [REVERT_COMMIT_SHA]: {
      sha: REVERT_COMMIT_SHA,
      tree: { sha: '88'.repeat(20) },
      parents: [{ sha: MERGE_SHA }],
      committer: { date: wfRunIso },
    },
    [REVERT_INTEGRATION_SHA]: {
      sha: REVERT_INTEGRATION_SHA,
      tree: { sha: '88'.repeat(20) },
      parents: [{ sha: MERGE_SHA }, { sha: REVERT_COMMIT_SHA }],
      committer: { date: wfRunIso },
    },
  }

  const repoFiles = {
    'rblvnt.agents/wrangler.jsonc': SAMPLE_WRANGLER_SAFE,
    'rblvnt.agents/worker.js': SAMPLE_MODULES_SAFE['worker.js'],
    'rblvnt.agents/lab-research-registry.js': SAMPLE_MODULES_SAFE['lab-research-registry.js'],
    'rblvnt.agents/lab-queue.js': SAMPLE_MODULES_SAFE['lab-queue.js'],
  }

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    const p = u.pathname
    const m = (req.method || 'GET').toUpperCase()
    const raw = await readReqBody(req)
    const send = (status, body, contentType = 'application/json') => {
      res.writeHead(status, { 'Content-Type': contentType })
      res.end(typeof body === 'string' ? body : JSON.stringify(body))
    }

    // --- GitHub Mock Routes ---
    if (m === 'GET' && p.match(/^\/gh\/app\/installations\/[^/]+$/)) {
      const instId = p.split('/').pop()
      if (instId === PINNED_READER_INSTALLATION_ID) return send(200, state.ghReaderInstallation)
      return send(200, state.ghInstallation)
    }
    if (m === 'POST' && p.startsWith('/gh/app/installations/') && p.endsWith('/access_tokens')) {
      const instId = p.split('/')[4]
      const isReader = instId === PINNED_READER_INSTALLATION_ID
      const tok = `${isReader ? 'ghs_rdr_' : 'ghs_mrg_'}${randomUUID().replace(/-/g, '')}`
      state.mintedTokens.push(tok)
      return send(201, {
        token: tok,
        expires_at: ghTokenExpiryIso,
        repository_selection: 'selected',
        repositories: [{ full_name: 'rebelventures/rblvnt' }],
        permissions: isReader
          ? { actions: 'read', checks: 'read', contents: 'read', metadata: 'read', pull_requests: 'read' }
          : { contents: 'write', pull_requests: 'write', checks: 'read', metadata: 'read' },
      })
    }
    if (m === 'DELETE' && p === '/gh/installation/token') {
      state.revokedTokens.push(req.headers.authorization)
      return send(204, '')
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls') {
      return send(200, state.revertPr ? [state.revertPr] : [])
    }
    if (m === 'POST' && p === '/gh/repos/rebelventures/rblvnt/pulls') {
      const body = JSON.parse(raw || '{}')
      state.revertPrCalls.push(body)
      state.revertPr = {
        number: 99,
        state: 'open',
        merged: false,
        merge_commit_sha: REVERT_INTEGRATION_SHA,
        draft: false,
        mergeable: true,
        user: { login: 'rblvnt-release-app[bot]' },
        head: { sha: REVERT_COMMIT_SHA, ref: body.head },
        base: { ref: body.base, sha: state.branchHeads[body.base] },
      }
      return send(201, state.revertPr)
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls/48') {
      return send(200, state.pr)
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls/99') {
      return state.revertPr ? send(200, state.revertPr) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/git/ref/heads/')) {
      const br = decodeURIComponent(p.slice('/gh/repos/rebelventures/rblvnt/git/ref/heads/'.length))
      const sha = state.branchHeads[br]
      return sha ? send(200, { object: { sha } }) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls/48/reviews') {
      return send(200, state.reviews)
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls/99/reviews') {
      return send(200, state.revertPrReviews)
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/rulesets') {
      const summaries = Object.values(state.rulesetDetails).map(rs => ({
        id: rs.id,
        name: rs.name,
        target: rs.target,
        enforcement: rs.enforcement,
      }))
      return send(200, summaries)
    }
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/rulesets\/\d+$/)) {
      const id = p.split('/').pop()
      const detail = state.rulesetDetails[id]
      return detail ? send(200, detail) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p === `/gh/repos/rebelventures/rblvnt/commits/${HEAD_SHA}/check-runs`) {
      return send(200, {
        check_runs: [
          {
            id: 7001,
            name: 'main-tests',
            status: 'completed',
            conclusion: state.mainCheckConclusion,
            head_sha: HEAD_SHA,
            app: { slug: 'github-actions' },
            details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52250001/job/7001',
          },
          {
            id: 7002,
            name: 'worker-tests',
            status: 'completed',
            conclusion: state.workerCheckConclusion,
            head_sha: HEAD_SHA,
            app: { slug: 'github-actions' },
            details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52250002/job/7002',
          },
        ],
      })
    }
    if (m === 'GET' && p === `/gh/repos/rebelventures/rblvnt/commits/${REVERT_COMMIT_SHA}/check-runs`) {
      return send(200, { check_runs: state.revertPrChecks })
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/actions/runs/')) {
      const id = p.split('/').pop()
      const isRevert = id === '52250099'
      const conclusion = isRevert
        ? 'success'
        : id === '52250001'
          ? state.mainCheckConclusion
          : state.workerCheckConclusion
      return send(200, {
        id: Number(id),
        repository: { full_name: 'rebelventures/rblvnt' },
        path: '.github/workflows/test.yml',
        event: 'pull_request',
        status: 'completed',
        conclusion,
        head_sha: isRevert ? REVERT_COMMIT_SHA : HEAD_SHA,
        created_at: wfRunIso,
        run_started_at: wfRunIso,
        pull_requests: [],
      })
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/git/commits/')) {
      const sha = p.split('/').pop()
      return commits[sha] ? send(200, commits[sha]) : send(404, { message: 'Not Found' })
    }
    if (m === 'POST' && p === '/gh/repos/rebelventures/rblvnt/git/commits') {
      return send(201, { sha: REVERT_COMMIT_SHA })
    }
    if (m === 'POST' && p === '/gh/repos/rebelventures/rblvnt/git/refs') {
      return send(201, { ref: 'refs/heads/rollback/main-c3c3c3c3', object: { sha: REVERT_COMMIT_SHA } })
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/contents/')) {
      const ref = u.searchParams.get('ref')
      if (ref !== HEAD_SHA && ref !== INTEGRATION_SHA) return send(404, { message: 'Unpinned ref' })
      const relPath = decodeURIComponent(p.slice('/gh/repos/rebelventures/rblvnt/contents/'.length))
      const content = repoFiles[relPath]
      if (typeof content !== 'string') return send(404, { message: 'Not Found' })
      return send(200, { encoding: 'base64', content: Buffer.from(content, 'utf8').toString('base64') })
    }
    if (m === 'PUT' && p === '/gh/repos/rebelventures/rblvnt/pulls/48/merge') {
      const body = JSON.parse(raw || '{}')
      state.mergeCalls.push(body)
      state.pr = { ...state.pr, state: 'closed', merged: true, merge_commit_sha: MERGE_SHA }
      state.branchHeads[state.pr.base.ref] = MERGE_SHA
      return send(200, { merged: true, sha: MERGE_SHA })
    }
    if (m === 'PUT' && p === '/gh/repos/rebelventures/rblvnt/pulls/99/merge') {
      const body = JSON.parse(raw || '{}')
      state.revertMergeCalls.push(body)
      if (state.revertPr) state.revertPr = { ...state.revertPr, state: 'closed', merged: true, merge_commit_sha: REVERT_MERGE_SHA }
      return send(200, { merged: true, sha: REVERT_MERGE_SHA })
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/deployments') {
      return send(200, [{ id: 901, sha: MERGE_SHA, environment: 'github-pages' }])
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/deployments/901/statuses') {
      return send(200, [{ state: 'success' }])
    }

    // --- Cloudflare Mock Routes ---
    if (m === 'GET' && p === '/cf/user/tokens/verify') {
      return send(401, { success: false, errors: [{ code: 1000, message: 'Account-owned tokens must use /accounts/{id}/tokens/verify' }] })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens/verify`) {
      return send(200, {
        success: true,
        result: { id: PINNED_CF_TOKEN_ID, status: 'active', expires_on: cfTokenExpiryIso },
      })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens/permission_groups`) {
      if (req.headers.authorization !== `Bearer ${TEST_CF_POLICY_VERIFIER_TOKEN}`) {
        return send(403, { success: false, errors: [{ message: 'Forbidden' }] })
      }
      return send(200, {
        success: true,
        result: [{
          id: FIXTURE_CF_WORKER_EDITOR_GROUP_ID,
          name: 'Individual Workers Editor',
          scopes: ['com.cloudflare.edge.worker.script'],
          is_selectable: true,
        }],
      })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens/${PINNED_CF_TOKEN_ID}`) {
      if (req.headers.authorization !== `Bearer ${TEST_CF_POLICY_VERIFIER_TOKEN}`) {
        return send(403, { success: false, errors: [{ message: 'Forbidden' }] })
      }
      return send(200, {
        success: true,
        result: {
          id: PINNED_CF_TOKEN_ID,
          status: 'active',
          expires_on: cfTokenExpiryIso,
          policies: [
            {
              effect: 'allow',
              resources: {
                [`com.cloudflare.api.account.${PINNED_CF_ACCOUNT_ID}`]: {
                  [FIXTURE_CF_WORKER_RESOURCE_KEY]: '*',
                },
              },
              permission_groups: [
                { id: FIXTURE_CF_WORKER_EDITOR_GROUP_ID, name: 'Individual Workers Editor' },
              ],
            },
          ],
        },
      })
    }
    if (
      m === 'GET' && (
        p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/billing/profile` ||
        p === '/cf/zones' ||
        p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/d1/database` ||
        p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens` ||
        p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/r2/buckets` ||
        p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/storage/kv/namespaces` ||
        p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/queues`
      )
    ) {
      return send(403, { success: false, errors: [{ message: 'Forbidden' }] })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/settings`) {
      return send(200, {
        success: true,
        result: {
          logpush: false,
          bindings: [
            { type: 'd1', name: 'OBS' },
            { type: 'ai', name: 'AI' },
            { type: 'plain_text', name: 'AI_BRIEF_ENABLED', text: 'false' },
          ],
        },
      })
    }
    if (m === 'POST' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/versions`) {
      state.workerUploads.push({ length: raw.length })
      return send(200, { success: true, result: { id: NEW_WORKER_VERSION } })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/deployments`) {
      return send(200, {
        success: true,
        result: {
          deployments: [
            { id: 'dep-live', versions: [{ version_id: state.activeWorkerVersion, percentage: 100 }] },
          ],
        },
      })
    }
    if (m === 'POST' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/deployments`) {
      const body = JSON.parse(raw || '{}')
      const targetVer = body.versions?.[0]?.version_id || null
      state.workerDeployments.push(body)
      if (targetVer) state.activeWorkerVersion = targetVer
      return send(200, {
        success: true,
        result: { id: `dep-${state.workerDeployments.length}`, versions: [{ version_id: state.activeWorkerVersion, percentage: 100 }] },
      })
    }

    // --- Worker / Pages / Lab Mock Routes ---
    if (m === 'GET' && p === '/worker/healthz') {
      const isNew = state.activeWorkerVersion === NEW_WORKER_VERSION
      const status = isNew ? state.newWorkerHealthzStatus : state.prevWorkerHealthzStatus
      const gitSha = isNew ? state.newWorkerHealthzSha : state.prevWorkerHealthzSha
      return send(status, {
        service: 'rblvnt.agents',
        status: status === 200 ? 'ok' : 'error',
        version: state.activeWorkerVersion,
        gitSha,
      })
    }
    if (m === 'POST' && p === '/worker/mcp') {
      if (!state.smokeMcpOk) return send(500, { error: 'smoke failed' })
      return send(200, { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'ok' }] } })
    }
    if (m === 'GET' && p === '/pages/') {
      return send(200, '<!doctype html><html><body>rblvnt</body></html>', 'text/html')
    }
    if (m === 'GET' && p === '/pages/lab/') {
      return send(
        200,
        '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head></html>',
        'text/html'
      )
    }
    if (m === 'POST' && p === '/lab/lab') {
      const body = JSON.parse(raw || '{}')
      state.labAuditPosts.push(body)
      return send(200, { id: 9500 + state.labAuditPosts.length })
    }

    return send(404, { error: `Unmocked ${m} ${p}` })
  })

  const baseUrl = await listenOnLoopback(server)
  return {
    baseUrl,
    state,
    close: () => closeServer(server),
  }
}

function writeKeyFiles(dir) {
  fs.mkdirSync(dir, { recursive: true })
  const runnerKeyFile = path.join(dir, 'runner-549.pem')
  const readerKeyFile = path.join(dir, 'reader-549.pem')
  if (!fs.existsSync(runnerKeyFile)) fs.writeFileSync(runnerKeyFile, TEST_APP_PRIVATE_KEY_PEM, { mode: 0o600 })
  if (!fs.existsSync(readerKeyFile)) fs.writeFileSync(readerKeyFile, TEST_READER_PRIVATE_KEY_PEM, { mode: 0o600 })
  return { runnerKeyFile, readerKeyFile }
}

function buildEnabledEnv({ dbPath, codeRoot, manifestSha256, mockBaseUrl, overrides = {} }) {
  const { runnerKeyFile, readerKeyFile } = writeKeyFiles(path.dirname(dbPath))
  return {
    PATH: process.env.PATH || '',
    RELEASE_DISPATCHER_ENABLED: 'true',
    RELEASE_TRUSTED_RUNNER: 'true',
    RELEASE_RUNNER_HOST: '127.0.0.1',
    RELEASE_RUNNER_PORT: '0',
    RELEASE_TRUSTED_CODE_ROOT: codeRoot,
    RELEASE_TRUSTED_COMMIT_SHA: PINNED_RUNNER_COMMIT,
    RELEASE_TRUSTED_MANIFEST_SHA256: manifestSha256,
    RELEASE_STATE_DB_PATH: dbPath,
    RELEASE_GITHUB_APP_ID: PINNED_RUNNER_APP_ID,
    RELEASE_GITHUB_INSTALLATION_ID: PINNED_RUNNER_INSTALLATION_ID,
    RELEASE_GITHUB_PRIVATE_KEY_FILE: runnerKeyFile,
    RELEASE_GITHUB_READER_APP_ID: PINNED_READER_APP_ID,
    RELEASE_GITHUB_READER_INSTALLATION_ID: PINNED_READER_INSTALLATION_ID,
    RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: readerKeyFile,
    RELEASE_GITHUB_API_BASE: `${mockBaseUrl}/gh`,
    RELEASE_CLOUDFLARE_ACCOUNT_ID: PINNED_CF_ACCOUNT_ID,
    RELEASE_CLOUDFLARE_TOKEN_ID: PINNED_CF_TOKEN_ID,
    RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID: FIXTURE_CF_WORKER_EDITOR_GROUP_ID,
    RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: FIXTURE_CF_WORKER_RESOURCE_KEY,
    RELEASE_CLOUDFLARE_API_TOKEN: TEST_CF_DEPLOY_TOKEN,
    RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN: TEST_CF_POLICY_VERIFIER_TOKEN,
    RELEASE_CLOUDFLARE_API_BASE: `${mockBaseUrl}/cf`,
    RELEASE_WORKER_ORIGIN: `${mockBaseUrl}/worker`,
    RELEASE_PAGES_ORIGIN: `${mockBaseUrl}/pages`,
    RELEASE_LAB_BASE_URL: `${mockBaseUrl}/lab`,
    RELEASE_LAB_AUDIT_TOKEN: TEST_LAB_AUDIT_TOKEN,
    RELEASE_LAB_PARENT_TICKET: '311',
    ...overrides,
  }
}

function buildFullSpec(overrides = {}) {
  return {
    repo: 'rebelventures/rblvnt',
    prNumber: 48,
    headSha: HEAD_SHA,
    baseBranch: 'main',
    baseSha: BASE_SHA,
    integrationSha: INTEGRATION_SHA,
    targetEnv: 'rblvnt-full',
    artifactDigest: SAMPLE_ARTIFACT_DIGEST,
    orderedPlan: [
      { action: 'deploy_worker', target: 'rblvnt-agents' },
      { action: 'merge_pr', target: 'rebelventures/rblvnt' },
      { action: 'verify_pages', target: 'rblvnt.com' },
      { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' },
    ],
    rollbackPlan: [
      { action: 'rollback_worker', target: 'rblvnt-agents', previousVersionOrSha: PREV_WORKER_VERSION },
      { action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: BASE_SHA },
    ],
    ttlMinutes: 30,
    ...overrides,
  }
}

function buildWorkerOnlySpec(overrides = {}) {
  return {
    repo: 'rebelventures/rblvnt',
    prNumber: 48,
    headSha: HEAD_SHA,
    baseBranch: 'rblvnt.agents',
    baseSha: BASE_SHA,
    integrationSha: INTEGRATION_SHA,
    targetEnv: 'rblvnt-agents',
    artifactDigest: SAMPLE_ARTIFACT_DIGEST,
    orderedPlan: [
      { action: 'deploy_worker', target: 'rblvnt-agents' },
      { action: 'merge_pr', target: 'rebelventures/rblvnt' },
      { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' },
    ],
    rollbackPlan: [
      { action: 'rollback_worker', target: 'rblvnt-agents', previousVersionOrSha: PREV_WORKER_VERSION },
      { action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: BASE_SHA },
    ],
    ttlMinutes: 30,
    ...overrides,
  }
}

function makeEvidencePayload({
  ruleset,
  branch = 'main',
  prNumber = 48,
  headSha = HEAD_SHA,
  baseSha = BASE_SHA,
  integrationSha = INTEGRATION_SHA,
  attemptId,
  phase,
  nowMs,
  checkedOffsetMs = -5000,
  ttlMs = 120000,
  overrides = {},
}) {
  const checkedAt = new Date(nowMs + checkedOffsetMs).toISOString()
  const expiresAt = new Date(nowMs + checkedOffsetMs + ttlMs).toISOString()
  const versionPin = computeRulesetVersionRecord(ruleset)
  return {
    repo: 'rebelventures/rblvnt',
    branch,
    prNumber,
    headSha,
    baseSha,
    integrationSha,
    attemptId,
    phase,
    rulesetVersions: [versionPin],
    enforced: true,
    bypassCount: 0,
    bypassActors: [],
    checkedAt,
    expiresAt,
    evidenceNonce: `ev-${phase}-${randomUUID()}`,
    ...overrides,
  }
}

async function submitPhaseVerifications(baseUrl, approverCred, phases, baseArgs) {
  const results = []
  for (const phase of phases) {
    const payload = makeEvidencePayload({ ...baseArgs, phase })
    const res = await signedPost(baseUrl, '/v1/ruleset-verifications', approverCred, payload, new Date(baseArgs.nowMs).toISOString())
    assert.equal(res.status, 201, `Expected 201 for phase ${phase}, got ${res.status}: ${JSON.stringify(res.json)}`)
    results.push(res.json)
  }
  return results
}

test('#549 getBranchProtection preserves fail-closed bypassCount:1 for redacted/nonempty rulesets and emits canonical version pins', async () => {
  const mock = await startRedactedRulesetMockProviders()
  try {
    const gh = new GitHubReleaseAdapter({
      apiBase: `${mock.baseUrl}/gh`,
      pagesSiteBase: `${mock.baseUrl}/pages`,
      readToken: TEST_GH_READ_TOKEN,
      requireLeaseGuard: false,
    })

    // 1. Real non-admin reader (bypass_actors omitted) on main & rblvnt.agents -> enforced:true, bypassCount:1 (fail closed), visibility:'redacted'
    for (const [branch, rsId] of [['main', '30636137'], ['rblvnt.agents', '30636166']]) {
      const p = await gh.getBranchProtection({ repo: 'rebelventures/rblvnt', branch })
      assert.equal(p.enforced, true)
      assert.equal(p.bypassCount, 1, `${branch} must fail closed with bypassCount=1 when bypass_actors is redacted`)
      assert.equal(p.visibleBypassCount, 0)
      assert.equal(p.bypassActorsVisibility, 'redacted')
      assert.deepEqual(p.redactedRulesetIds, [rsId])
      assert.equal(p.rulesetVersionsComplete, true)
      assert.equal(p.rulesetVersions.length, 1)
      assert.equal(p.rulesetVersions[0].id, rsId)
      assert.equal(p.rulesetVersions[0].updatedAt, mock.state.rulesetUpdatedAt)
      assert.match(p.rulesetVersionsDigest, /^[0-9a-f]{64}$/)
    }

    // 2. Visible empty bypass_actors -> bypassCount:0, visibility:'visible'
    mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt, {
      includeBypassActors: true,
      bypassActors: [],
    })
    const visibleEmpty = await gh.getBranchProtection({ repo: 'rebelventures/rblvnt', branch: 'main' })
    assert.equal(visibleEmpty.enforced, true)
    assert.equal(visibleEmpty.bypassCount, 0)
    assert.equal(visibleEmpty.bypassActorsVisibility, 'visible')

    // 3. Visible non-empty bypass_actors -> bypassCount:1, visibleBypassCount:1, visibility:'visible_nonempty'
    mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt, {
      includeBypassActors: true,
      bypassActors: [{ actor_id: 5, actor_type: 'RepositoryRole' }],
    })
    const visibleNonEmpty = await gh.getBranchProtection({ repo: 'rebelventures/rblvnt', branch: 'main' })
    assert.equal(visibleNonEmpty.enforced, true)
    assert.equal(visibleNonEmpty.bypassCount, 1)
    assert.equal(visibleNonEmpty.visibleBypassCount, 1)
    assert.equal(visibleNonEmpty.bypassActorsVisibility, 'visible_nonempty')

    // 4. Redacted ruleset missing updated_at -> rulesetVersionsComplete:false (fail closed)
    const noUpdatedAt = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt)
    delete noUpdatedAt.updated_at
    mock.state.rulesetDetails['30636137'] = noUpdatedAt
    const incomplete = await gh.getBranchProtection({ repo: 'rebelventures/rblvnt', branch: 'main' })
    assert.equal(incomplete.bypassActorsVisibility, 'redacted')
    assert.equal(incomplete.rulesetVersionsComplete, false)
  } finally {
    await mock.close()
  }
})

test('#549 authorized full & worker releases succeed in isolation under redacted bypass_actors using independent approver verification', async () => {
  await withTempDir(async dir => {
    const mock = await startRedactedRulesetMockProviders()
    let handle = null
    try {
      const dbPath = path.join(dir, 'redacted-success.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)

      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      handle = await startReleaseRunnerCli({
        env: buildEnabledEnv({ dbPath, codeRoot: CODE_ROOT, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl }),
        argv: [],
        stdout: { write() {} },
        now: () => mock.state.nowIso,
      })
      const base = `http://127.0.0.1:${handle.port}`

      // Full release on main (ruleset 30636137 with omitted bypass_actors)
      const fullSpec = buildFullSpec()
      const auth = await signedPost(base, '/v1/authorizations', approver.credential, fullSpec, mock.state.nowIso)
      assert.equal(auth.status, 201)

      const attemptId = 'att-main-full-01'
      const submitted = await submitPhaseVerifications(
        base,
        approver.credential,
        ['preflight', 'deploy_worker', 'merge_pr', 'verify_pages'],
        {
          ruleset: mock.state.rulesetDetails['30636137'],
          branch: 'main',
          prNumber: 48,
          headSha: HEAD_SHA,
          baseSha: BASE_SHA,
          integrationSha: INTEGRATION_SHA,
          attemptId,
          nowMs: mock.state.nowMs,
        }
      )
      assert.equal(submitted.length, 4)

      const exec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...fullSpec,
        authorizationId: auth.json.authorizationId,
        attemptId,
      }, mock.state.nowIso)
      assert.equal(exec.status, 200, JSON.stringify(exec.json))
      assert.equal(exec.json.status, 'succeeded')
      assert.equal(exec.json.workerVersionId, NEW_WORKER_VERSION)
      assert.equal(exec.json.mergeSha, MERGE_SHA)
      assert.equal(exec.json.bypassVerifications.length, 4)
      assert.deepEqual(
        exec.json.bypassVerifications.map(v => v.phase),
        ['preflight', 'deploy_worker', 'merge_pr', 'verify_pages']
      )
      assert.equal(mock.state.labAuditPosts.length, 1)
      assert.match(mock.state.labAuditPosts[0].args.note, /BypassVerifications:/)
      assert.match(mock.state.labAuditPosts[0].args.note, /preflight:rbv_/)
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(approver.credential))
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(requestor.credential))

      // Worker-only release on rblvnt.agents (ruleset 30636166 with omitted bypass_actors)
      mock.state.pr = {
        ...mock.state.pr,
        state: 'open',
        merged: false,
        merge_commit_sha: INTEGRATION_SHA,
        base: { ref: 'rblvnt.agents', sha: BASE_SHA },
      }
      mock.state.branchHeads['rblvnt.agents'] = BASE_SHA
      mock.state.activeWorkerVersion = PREV_WORKER_VERSION
      const workerSpec = buildWorkerOnlySpec()
      const authW = await signedPost(base, '/v1/authorizations', approver.credential, workerSpec, mock.state.nowIso)
      assert.equal(authW.status, 201)

      await submitPhaseVerifications(
        base,
        approver.credential,
        ['preflight', 'deploy_worker', 'merge_pr'],
        {
          ruleset: mock.state.rulesetDetails['30636166'],
          branch: 'rblvnt.agents',
          prNumber: 48,
          headSha: HEAD_SHA,
          baseSha: BASE_SHA,
          integrationSha: INTEGRATION_SHA,
          attemptId: authW.json.authorizationId,
          nowMs: mock.state.nowMs,
        }
      )

      const execW = await signedPost(base, '/v1/releases', requestor.credential, {
        ...workerSpec,
        authorizationId: authW.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(execW.status, 200, JSON.stringify(execW.json))
      assert.equal(execW.json.status, 'succeeded')
      assert.equal(execW.json.bypassVerifications.length, 3)
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

test('#549 rejects absent, nonempty, stale, replayed, changed-ruleset, mismatched, unauthorized, self-verified, and revoked-verifier evidence fail-closed', async () => {
  await withTempDir(async dir => {
    const mock = await startRedactedRulesetMockProviders()
    let currentNowMs = mock.state.nowMs
    let handle = null
    try {
      const dbPath = path.join(dir, 'redacted-negatives.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)

      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      const owner = idStore.provisionIdentity({ actor: 'sergio-owner', role: 'owner', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      const startRunner = () => startReleaseRunnerCli({
        env: buildEnabledEnv({ dbPath, codeRoot: CODE_ROOT, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl }),
        argv: [],
        stdout: { write() {} },
        now: () => new Date(currentNowMs).toISOString(),
      })

      handle = await startRunner()
      let base = `http://127.0.0.1:${handle.port}`
      const spec = buildFullSpec()
      const auth = await signedPost(base, '/v1/authorizations', approver.credential, spec, new Date(currentNowMs).toISOString())
      assert.equal(auth.status, 201)
      const authId = auth.json.authorizationId

      // 1. Absent evidence -> 409 BYPASS_VERIFICATION_MISSING (0 mutations)
      const missingRes = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-missing-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(missingRes.status, 409)
      assert.equal(missingRes.json.errorCode, 'BYPASS_VERIFICATION_MISSING')

      // 2. Unauthorized role (requestor Steve trying to submit verification) -> 403 FORBIDDEN_ROLE
      const reqSubmit = await signedPost(
        base,
        '/v1/ruleset-verifications',
        requestor.credential,
        makeEvidencePayload({ ruleset: mock.state.rulesetDetails['30636137'], attemptId: 'att-forbid-01', phase: 'preflight', nowMs: currentNowMs }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(reqSubmit.status, 403)
      assert.equal(reqSubmit.json.errorCode, 'FORBIDDEN_ROLE')

      // 3. Self-verification (PR author === verifier) -> 403 SELF_APPROVAL
      mock.state.pr.user.login = 'rebelventures'
      const selfVerify = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({ ruleset: mock.state.rulesetDetails['30636137'], attemptId: 'att-self-01', phase: 'preflight', nowMs: currentNowMs }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(selfVerify.status, 403)
      assert.equal(selfVerify.json.errorCode, 'SELF_APPROVAL')
      mock.state.pr.user.login = 'geministeve'

      // 4. Non-empty bypass evidence -> 409 BYPASS_DETECTED at submission
      const nonEmptyCount = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          attemptId: 'att-nonempty-01',
          phase: 'preflight',
          nowMs: currentNowMs,
          overrides: { bypassCount: 1 },
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(nonEmptyCount.status, 409)
      assert.equal(nonEmptyCount.json.errorCode, 'BYPASS_DETECTED')

      const nonEmptyActors = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          attemptId: 'att-nonempty-02',
          phase: 'preflight',
          nowMs: currentNowMs,
          overrides: { bypassActors: [{ actor_id: 1, actor_type: 'RepositoryRole' }] },
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(nonEmptyActors.status, 409)
      assert.equal(nonEmptyActors.json.errorCode, 'BYPASS_DETECTED')

      // 5. Over-long snapshot TTL (> 5m) & stale evidence -> 409 BYPASS_VERIFICATION_STALE
      const snapshotTtl = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          attemptId: 'att-snapshot-01',
          phase: 'preflight',
          nowMs: currentNowMs,
          ttlMs: MAX_BYPASS_EVIDENCE_TTL_MS + 60000,
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(snapshotTtl.status, 409)
      assert.equal(snapshotTtl.json.errorCode, 'BYPASS_VERIFICATION_STALE')

      // Submit valid short-lived evidence (30s TTL), then advance clock past expiry -> BYPASS_VERIFICATION_STALE
      const shortEv = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          attemptId: 'att-stale-01',
          phase: 'preflight',
          nowMs: currentNowMs,
          checkedOffsetMs: 0,
          ttlMs: 30000,
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(shortEv.status, 201)
      currentNowMs += 35000
      const staleExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-stale-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(staleExec.status, 409)
      assert.equal(staleExec.json.errorCode, 'BYPASS_VERIFICATION_STALE')

      // 6. Duplicate evidenceNonce replay at submission -> 409 BYPASS_VERIFICATION_REPLAYED
      const fixedEvidenceNonce = `ev-fixed-nonce-${randomUUID()}`
      const firstSub = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          attemptId: 'att-replay-01',
          phase: 'preflight',
          nowMs: currentNowMs,
          overrides: { evidenceNonce: fixedEvidenceNonce },
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(firstSub.status, 201)
      const dupNonce = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          attemptId: 'att-replay-02',
          phase: 'preflight',
          nowMs: currentNowMs,
          overrides: { evidenceNonce: fixedEvidenceNonce },
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(dupNonce.status, 409)
      assert.equal(dupNonce.json.errorCode, 'BYPASS_VERIFICATION_REPLAYED')

      // 7. Consumed evidence replay rejected BOTH immediately AND after full runner restart on same WAL SQLite
      mock.state.mainCheckConclusion = 'failure' // Force preflight failure AFTER consuming preflight verification
      const consumeAttempt = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-replay-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(consumeAttempt.status, 409)
      assert.equal(consumeAttempt.json.errorCode, 'CI_FAILED')
      mock.state.mainCheckConclusion = 'success'

      // Restart runner against the exact same durable SQLite DB
      await handle.shutdown()
      handle = await startRunner()
      base = `http://127.0.0.1:${handle.port}`

      const replayAfterRestart = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-replay-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(replayAfterRestart.status, 409)
      assert.equal(replayAfterRestart.json.errorCode, 'BYPASS_VERIFICATION_REPLAYED')

      // 8. Changed live ruleset updated_at (e.g., silent bypass_actors edit) -> 409 BYPASS_VERIFICATION_CHANGED
      await submitPhaseVerifications(base, approver.credential, ['preflight'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: 'att-changed-01',
        nowMs: currentNowMs,
      })
      const bumpedUpdatedAt = new Date(currentNowMs + 5000).toISOString()
      mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, bumpedUpdatedAt)
      const changedExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-changed-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(changedExec.status, 409)
      assert.equal(changedExec.json.errorCode, 'BYPASS_VERIFICATION_CHANGED')
      mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt)

      // 9. Mismatched headSha / phase / attemptId binding -> rejected
      const wrongShaEv = await signedPost(
        base,
        '/v1/ruleset-verifications',
        approver.credential,
        makeEvidencePayload({
          ruleset: mock.state.rulesetDetails['30636137'],
          headSha: '99'.repeat(20),
          attemptId: 'att-wrongsha-01',
          phase: 'preflight',
          nowMs: currentNowMs,
        }),
        new Date(currentNowMs).toISOString()
      )
      assert.equal(wrongShaEv.status, 201)
      const wrongShaExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-wrongsha-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(wrongShaExec.status, 409)
      assert.equal(wrongShaExec.json.errorCode, 'BYPASS_VERIFICATION_MISMATCH')

      // Submitting ONLY 'merge_pr' phase cannot satisfy 'preflight' phase
      await submitPhaseVerifications(base, approver.credential, ['merge_pr'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: 'att-wrongphase-01',
        nowMs: currentNowMs,
      })
      const wrongPhaseExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-wrongphase-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(wrongPhaseExec.status, 409)
      assert.equal(wrongPhaseExec.json.errorCode, 'BYPASS_VERIFICATION_MISSING')

      // 10. Live visible non-empty bypass_actors ALWAYS overrides external attestation -> 409 BYPASS_DETECTED
      await submitPhaseVerifications(base, approver.credential, ['preflight'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: 'att-livebypass-01',
        nowMs: currentNowMs,
      })
      mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt, {
        includeBypassActors: true,
        bypassActors: [{ actor_id: 1, actor_type: 'RepositoryRole' }],
      })
      const liveBypassExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-livebypass-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(liveBypassExec.status, 409)
      assert.equal(liveBypassExec.json.errorCode, 'BYPASS_DETECTED')
      mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt)

      // 11. Missing updated_at on redacted live ruleset -> 409 RULESET_VERSION_UNVERIFIED
      const missingUpdated = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt)
      delete missingUpdated.updated_at
      mock.state.rulesetDetails['30636137'] = missingUpdated
      const unverifiedVersionExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-noupd-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(unverifiedVersionExec.status, 409)
      assert.equal(unverifiedVersionExec.json.errorCode, 'RULESET_VERSION_UNVERIFIED')
      mock.state.rulesetDetails['30636137'] = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, mock.state.rulesetUpdatedAt)

      // 12. Revoking verifier identity AFTER submitting evidence blocks consumption -> 401 ACTOR_REVOKED
      await submitPhaseVerifications(base, approver.credential, ['preflight'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: 'att-revoked-verifier-01',
        nowMs: currentNowMs,
      })
      const revRes = await signedPost(base, '/v1/identities/revoke', owner.credential, {
        actor: 'rebelventures',
        reason: 'compromise_drill',
      }, new Date(currentNowMs).toISOString())
      assert.equal(revRes.status, 200)
      const revokedVerifierExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: authId,
        attemptId: 'att-revoked-verifier-01',
      }, new Date(currentNowMs).toISOString())
      assert.equal(revokedVerifierExec.status, 401)
      assert.equal(revokedVerifierExec.json.errorCode, 'ACTOR_REVOKED')

      // Confirm ZERO mutations occurred across all 12 negative scenarios
      assert.equal(mock.state.workerUploads.length, 0)
      assert.equal(mock.state.mergeCalls.length, 0)
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

test('#549 rollback under redacted bypass_actors stays fail-closed without revert_pr evidence and merges cleanly only with valid fresh revert_pr evidence', async () => {
  // Path A: Smoke check fails, revert PR #99 is already reviewed + CI green, BUT revert_pr bypass verification is MISSING -> fails closed, 0 revert merges!
  await withTempDir(async dir => {
    const mock = await startRedactedRulesetMockProviders({
      smokeMcpOk: false,
      revertPrReviews: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: REVERT_COMMIT_SHA }],
      revertPrChecks: [
        {
          id: 7099,
          name: 'main-tests',
          status: 'completed',
          conclusion: 'success',
          head_sha: REVERT_COMMIT_SHA,
          app: { slug: 'github-actions' },
          details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52250099/job/7099',
        },
      ],
    })
    let handle = null
    try {
      const dbPath = path.join(dir, 'rollback-missing.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      handle = await startReleaseRunnerCli({
        env: buildEnabledEnv({ dbPath, codeRoot: CODE_ROOT, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl }),
        argv: [],
        stdout: { write() {} },
        now: () => mock.state.nowIso,
      })
      const base = `http://127.0.0.1:${handle.port}`
      const spec = buildFullSpec()
      const auth = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(auth.status, 201)

      await submitPhaseVerifications(base, approver.credential, ['preflight', 'deploy_worker', 'merge_pr', 'verify_pages'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: auth.json.authorizationId,
        nowMs: mock.state.nowMs,
      })

      const exec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(exec.status, 409)
      assert.equal(exec.json.errorCode, 'ROLLBACK_FAILED')
      assert.equal(exec.json.rollback.abortedReason, 'ROLLBACK_PENDING_REVIEW_AND_CI')
      assert.equal(exec.json.rollback.actions[0].ok, true)
      assert.equal(exec.json.rollback.actions[0].restoredVersionId, PREV_WORKER_VERSION)
      assert.equal(exec.json.rollback.actions[1].ok, false)
      assert.equal(exec.json.rollback.actions[1].errorCode, 'ROLLBACK_PENDING_REVIEW_AND_CI')
      assert.equal(exec.json.rollback.actions[1].bypassVerificationErrorCode, 'BYPASS_VERIFICATION_MISSING')
      assert.equal(mock.state.revertPrCalls.length, 1)
      assert.equal(mock.state.revertMergeCalls.length, 0, 'Must NEVER merge revert PR without independent revert_pr zero-bypass verification')
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })

  // Path B: Smoke check fails, revert PR #99 has independent review + green main-tests + valid fresh phase:'revert_pr' verification -> merges cleanly!
  await withTempDir(async dir => {
    const mock = await startRedactedRulesetMockProviders({
      smokeMcpOk: false,
      revertPrReviews: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: REVERT_COMMIT_SHA }],
      revertPrChecks: [
        {
          id: 7099,
          name: 'main-tests',
          status: 'completed',
          conclusion: 'success',
          head_sha: REVERT_COMMIT_SHA,
          app: { slug: 'github-actions' },
          details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52250099/job/7099',
        },
      ],
    })
    let handle = null
    try {
      const dbPath = path.join(dir, 'rollback-verified.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      handle = await startReleaseRunnerCli({
        env: buildEnabledEnv({ dbPath, codeRoot: CODE_ROOT, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl }),
        argv: [],
        stdout: { write() {} },
        now: () => mock.state.nowIso,
      })
      const base = `http://127.0.0.1:${handle.port}`
      const spec = buildFullSpec()
      const auth = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(auth.status, 201)

      await submitPhaseVerifications(base, approver.credential, ['preflight', 'deploy_worker', 'merge_pr', 'verify_pages'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: auth.json.authorizationId,
        nowMs: mock.state.nowMs,
      })
      // Submit dedicated phase:'revert_pr' verification bound to revert PR #99 exact SHAs
      await submitPhaseVerifications(base, approver.credential, ['revert_pr'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 99,
        headSha: REVERT_COMMIT_SHA,
        baseSha: MERGE_SHA,
        integrationSha: REVERT_INTEGRATION_SHA,
        attemptId: `${auth.json.authorizationId}:rb`,
        nowMs: mock.state.nowMs,
      })

      const exec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth.json.authorizationId,
        rollbackAttemptId: `${auth.json.authorizationId}:rb`,
      }, mock.state.nowIso)
      assert.equal(exec.status, 200, JSON.stringify(exec.json))
      assert.equal(exec.json.status, 'rolled_back')
      assert.equal(exec.json.rollback.ok, true)
      assert.equal(exec.json.rollback.actions[0].restoredVersionId, PREV_WORKER_VERSION)
      assert.equal(exec.json.rollback.actions[1].revertCommitSha, REVERT_MERGE_SHA)
      assert.match(exec.json.rollback.actions[1].bypassVerificationId, /^rbv_[0-9a-f]{24}$/)
      assert.equal(mock.state.revertMergeCalls.length, 1)
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })

  // Path C: Changed ruleset version on revert_pr -> rejected fail-closed with BYPASS_VERIFICATION_CHANGED, 0 revert merges!
  await withTempDir(async dir => {
    const mock = await startRedactedRulesetMockProviders({
      smokeMcpOk: false,
      revertPrReviews: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: REVERT_COMMIT_SHA }],
      revertPrChecks: [
        {
          id: 7099,
          name: 'main-tests',
          status: 'completed',
          conclusion: 'success',
          head_sha: REVERT_COMMIT_SHA,
          app: { slug: 'github-actions' },
          details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52250099/job/7099',
        },
      ],
    })
    let handle = null
    try {
      const dbPath = path.join(dir, 'rollback-changed.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      handle = await startReleaseRunnerCli({
        env: buildEnabledEnv({ dbPath, codeRoot: CODE_ROOT, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl }),
        argv: [],
        stdout: { write() {} },
        now: () => mock.state.nowIso,
      })
      const base = `http://127.0.0.1:${handle.port}`
      const spec = buildFullSpec()
      const auth = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(auth.status, 201)

      await submitPhaseVerifications(base, approver.credential, ['preflight', 'deploy_worker', 'merge_pr', 'verify_pages'], {
        ruleset: mock.state.rulesetDetails['30636137'],
        branch: 'main',
        prNumber: 48,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        integrationSha: INTEGRATION_SHA,
        attemptId: auth.json.authorizationId,
        nowMs: mock.state.nowMs,
      })
      // Submit revert_pr evidence pinned to an older ruleset updatedAt than live GitHub
      const olderRuleset = makeRedactedRuleset(RULESET_MAIN_SPEC, 30636137, new Date(mock.state.nowMs - 60 * 60 * 1000).toISOString())
      await submitPhaseVerifications(base, approver.credential, ['revert_pr'], {
        ruleset: olderRuleset,
        branch: 'main',
        prNumber: 99,
        headSha: REVERT_COMMIT_SHA,
        baseSha: MERGE_SHA,
        integrationSha: REVERT_INTEGRATION_SHA,
        attemptId: auth.json.authorizationId,
        nowMs: mock.state.nowMs,
      })

      const exec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(exec.status, 409)
      assert.equal(exec.json.errorCode, 'ROLLBACK_FAILED')
      assert.equal(exec.json.rollback.actions[1].bypassVerificationErrorCode, 'BYPASS_VERIFICATION_CHANGED')
      assert.equal(mock.state.revertMergeCalls.length, 0)
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

test('#549 isolated 7-file OS child process activation under redacted rulesets + GitHub credential doc consistency', async () => {
  // 1. Verify docs/release-runner-windows-setup.md omits Actions on merge App and keeps Actions read on separate read token
  const doc = fs.readFileSync(path.join(CODE_ROOT, 'docs', 'release-runner-windows-setup.md'), 'utf8')
  const sec5 = doc.slice(doc.indexOf('## 5.'))
  assert.match(sec5, /Contents: R\/W.*Pull Requests: R\/W.*Checks: R.*Metadata: R/)
  assert.match(sec5, /omit `Actions`/i, 'Section 5 must explicitly omit Actions from the merge GitHub App')
  assert.doesNotMatch(sec5, /GitHub App[^.\n]*Actions:\s*R/, 'Section 5 must not grant Actions: R on the merge GitHub App')
  assert.match(doc, /RELEASE_GITHUB_READER_APP_ID.*Actions/i, 'Section 4A must retain Actions Read on the separate Reader App')
  assert.match(doc, /RELEASE_GITHUB_READER_PRIVATE_KEY_FILE/, 'Section 4A must require protected Reader key file')
  assert.match(doc, /\/v1\/ruleset-verifications/, 'Setup doc must document independent zero-bypass ruleset verification')

  // 2. Spawn isolated OS Node 24 child process from staged 7-file pinned root and verify redacted ruleset release end-to-end
  await withTempDir(async dir => {
    const mock = await startRedactedRulesetMockProviders()
    try {
      const stagedRoot = path.join(dir, 'trusted-runner-549')
      const stagedScripts = path.join(stagedRoot, 'scripts')
      fs.mkdirSync(stagedScripts, { recursive: true })
      for (const f of [...TRUSTED_RUNNER_FILES, 'release-runner-cli.mjs']) {
        fs.copyFileSync(path.join(SCRIPTS_DIR, f), path.join(stagedScripts, f))
      }
      const manifest = computeTrustedCodeManifest(stagedScripts, stagedRoot)
      const pemPath = path.join(dir, 'gh-app-549.pem')
      fs.writeFileSync(pemPath, TEST_APP_PRIVATE_KEY_PEM, { mode: 0o600 })
      const readerPemPath = path.join(dir, 'gh-reader-549.pem')
      fs.writeFileSync(readerPemPath, TEST_READER_PRIVATE_KEY_PEM, { mode: 0o600 })

      const dbPath = path.join(dir, 'child-549.sqlite')
      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      const proc = await startCliProcess(
        path.join(stagedScripts, 'release-runner-cli.mjs'),
        buildEnabledEnv({
          dbPath,
          codeRoot: stagedRoot,
          manifestSha256: manifest.manifestSha256,
          mockBaseUrl: mock.baseUrl,
          overrides: {
            RELEASE_GITHUB_PRIVATE_KEY_FILE: pemPath,
            RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: readerPemPath,
          },
        })
      )
      let stopResult
      try {
        assert.equal(proc.info.event, 'release_runner_listening')
        assert.equal(proc.info.enabled, true)
        assert.equal(proc.info.providersConfigured, true)

        const base = `http://127.0.0.1:${proc.info.port}`
        const nowIso = new Date().toISOString()
        const spec = buildFullSpec()

        const auth = await signedPost(base, '/v1/authorizations', approver.credential, spec, nowIso)
        assert.equal(auth.status, 201)

        // Without independent evidence -> fails closed (409 BYPASS_VERIFICATION_MISSING)
        const noEv = await signedPost(base, '/v1/releases', requestor.credential, {
          ...spec,
          authorizationId: auth.json.authorizationId,
          attemptId: 'child-att-01',
        }, nowIso)
        assert.equal(noEv.status, 409)
        assert.equal(noEv.json.errorCode, 'BYPASS_VERIFICATION_MISSING')

        // With independent reviewer evidence -> succeeds end-to-end
        await submitPhaseVerifications(base, approver.credential, ['preflight', 'deploy_worker', 'merge_pr', 'verify_pages'], {
          ruleset: mock.state.rulesetDetails['30636137'],
          branch: 'main',
          prNumber: 48,
          headSha: HEAD_SHA,
          baseSha: BASE_SHA,
          integrationSha: INTEGRATION_SHA,
          attemptId: 'child-att-02',
          nowMs: Date.now(),
        })
        const okExec = await signedPost(base, '/v1/releases', requestor.credential, {
          ...spec,
          authorizationId: auth.json.authorizationId,
          attemptId: 'child-att-02',
        }, new Date().toISOString())
        assert.equal(okExec.status, 200, JSON.stringify(okExec.json))
        assert.equal(okExec.json.status, 'succeeded')
        assert.equal(okExec.json.bypassVerifications.length, 4)
      } finally {
        stopResult = await stopCli(proc.child)
      }
      assertChildSigtermExit(stopResult, 'staged 7-file child process (#549)')
    } finally {
      await mock.close()
    }
  })
})

import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { spawn, execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { SqliteReleaseStateStore } from './release-dispatcher.mjs'
import {
  TRUSTED_RUNNER_FILES,
  computeTrustedCodeManifest,
} from './release-runner.mjs'
import {
  ReleaseIdentityStore,
  signRequestEnvelope,
} from './release-identities.mjs'
import { computeWorkerBundleDigest } from './release-adapters.mjs'
import {
  RULESET_MAIN_SPEC,
  RULESET_WORKER_SPEC,
} from './release-bootstrap-specs.mjs'
import { startReleaseRunnerCli } from './release-runner-cli.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const CLI_PATH = path.join(SCRIPTS_DIR, 'release-runner-cli.mjs')
const CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')
const IS_WINDOWS = process.platform === 'win32'

const HEAD_SHA = 'a1'.repeat(20)
const BASE_SHA = 'c3'.repeat(20)
const INTEGRATION_SHA = 'e5'.repeat(20)
const MERGE_SHA = 'f6'.repeat(20)
const PREV_WORKER_SHA = '45'.repeat(20)
const PINNED_RUNNER_COMMIT = '2f07e1ed80dc570a1c4e6337a29e685b9d7a1f02'
const PREV_WORKER_VERSION = 'abdf7df5-0000-4000-8000-000000000045'
const NEW_WORKER_VERSION = 'bb22cc33-dd44-44ee-88ff-112233445566'
const PINNED_CF_ACCOUNT_ID = 'acct-cli-test-001'
const PINNED_CF_TOKEN_ID = 'cf-tok-cli-deploy-001'
const FIXTURE_CF_WORKER_EDITOR_GROUP_ID = '11223344556677889900aabbccddeeff'
const FIXTURE_CF_WORKER_RESOURCE_KEY = 'com.cloudflare.edge.worker.script.rblvnt-agents'
const PINNED_RUNNER_APP_ID = '6434820'
const PINNED_RUNNER_INSTALLATION_ID = '198588985'
const PINNED_READER_APP_ID = '6434857'
const PINNED_READER_INSTALLATION_ID = '198590164'
const TEST_CF_DEPLOY_TOKEN = 'cf-cli-deploy-token-0123456789abcdef'
const TEST_CF_POLICY_VERIFIER_TOKEN = 'cf-cli-ro-policy-verifier-9876543210fedcba'
const TEST_LAB_AUDIT_TOKEN = 'lab-cli-audit-token-0123456789abcdef'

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-cli-'))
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

function startDisabledCli(dbPath, extraEnv = {}) {
  return startCliProcess(CLI_PATH, {
    PATH: process.env.PATH || '',
    RELEASE_DISPATCHER_ENABLED: 'false',
    RELEASE_RUNNER_HOST: '127.0.0.1',
    RELEASE_RUNNER_PORT: '0',
    RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
    RELEASE_STATE_DB_PATH: dbPath,
    ...extraEnv,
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

/**
 * Verifies child exit after SIGTERM:
 * - POSIX delivers SIGTERM to user-space handler -> graceful handle.shutdown() -> code 0, signal null.
 * - Windows TerminateProcess does not invoke SIGTERM handlers -> forced termination -> code null, signal SIGTERM.
 *   Graceful shutdown on Windows is separately proved via handle.shutdown() in the dedicated graceful-shutdown test.
 */
function assertChildSigtermExit(stopResult, label) {
  if (IS_WINDOWS) {
    assert.equal(stopResult.code, null, `${label}: Windows SIGTERM forced termination reports code null`)
    assert.equal(stopResult.signal, 'SIGTERM', `${label}: Windows SIGTERM forced termination reports signal SIGTERM`)
  } else {
    assert.equal(stopResult.code, 0, `${label}: POSIX CLI must exit cleanly with code 0 on SIGTERM`)
    assert.equal(stopResult.signal, null, `${label}: POSIX CLI must handle SIGTERM cleanly (signal null)`)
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

/**
 * Realistic loopback mock mirroring post-MR01 GitHub Rulesets (30636137 main,
 * 30636166 rblvnt.agents), dedicated data branch isolation, Cloudflare token
 * policy verification + 7 negative probes, Worker /healthz + /mcp, Pages, and Lab.
 */
async function startLauncherMockProviders(overrides = {}) {
  const nowMs = Date.now()
  const nowIso = new Date(nowMs).toISOString()
  const baseCommitIso = new Date(nowMs - 10 * 60 * 1000).toISOString()
  const integCommitIso = new Date(nowMs - 8 * 60 * 1000).toISOString()
  const wfRunIso = new Date(nowMs - 5 * 60 * 1000).toISOString()
  const ghTokenExpiryIso = new Date(nowMs + 55 * 60 * 1000).toISOString()
  const cfTokenExpiryIso = new Date(nowMs + 30 * 24 * 60 * 60 * 1000).toISOString()

  const mainRulesetDetail = { ...RULESET_MAIN_SPEC, id: 30636137 }
  const workerRulesetDetail = { ...RULESET_WORKER_SPEC, id: 30636166 }

  const state = {
    nowIso,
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
      data: '4f723e43'.repeat(5),
    },
    reviews: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: HEAD_SHA }],
    rulesetDetails: {
      '30636137': mainRulesetDetail,
      '30636166': workerRulesetDetail,
    },
    mainCheckConclusion: 'success',
    workerCheckConclusion: 'success',
    activeWorkerVersion: PREV_WORKER_VERSION,
    prevWorkerHealthzStatus: 200,
    prevWorkerHealthzSha: PREV_WORKER_SHA,
    newWorkerHealthzStatus: 200,
    newWorkerHealthzSha: HEAD_SHA,
    ghInstallationChecks: 0,
    cfPolicyChecks: 0,
    cfProbeCalls: [],
    mintedTokens: [],
    revokedTokens: [],
    mintedReaderTokens: [],
    revokedReaderTokens: [],
    workerUploads: [],
    workerDeployments: [],
    mergeCalls: [],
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
      committer: { date: nowIso },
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
      state.ghInstallationChecks += 1
      if (instId === PINNED_READER_INSTALLATION_ID) return send(200, state.ghReaderInstallation)
      return send(200, state.ghInstallation)
    }
    if (m === 'POST' && p.startsWith('/gh/app/installations/') && p.endsWith('/access_tokens')) {
      const instId = p.split('/')[4]
      const isReader = instId === PINNED_READER_INSTALLATION_ID
      const tok = `${isReader ? 'ghs_rdr_' : 'ghs_mrg_'}${randomUUID().replace(/-/g, '')}`
      if (isReader) state.mintedReaderTokens.push(tok)
      else state.mintedTokens.push(tok)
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
      const auth = String(req.headers.authorization || '')
      if (auth.includes('ghs_rdr_')) state.revokedReaderTokens.push(auth)
      else state.revokedTokens.push(auth)
      return send(204, '')
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls/48') {
      return send(200, state.pr)
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/git/ref/heads/')) {
      const br = decodeURIComponent(p.slice('/gh/repos/rebelventures/rblvnt/git/ref/heads/'.length))
      const sha = state.branchHeads[br]
      return sha ? send(200, { object: { sha } }) : send(404, { message: 'Not Found' })
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pulls/48/reviews') {
      return send(200, state.reviews)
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
            details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52140001/job/7001',
          },
          {
            id: 7002,
            name: 'worker-tests',
            status: 'completed',
            conclusion: state.workerCheckConclusion,
            head_sha: HEAD_SHA,
            app: { slug: 'github-actions' },
            details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52140002/job/7002',
          },
        ],
      })
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/actions/runs/')) {
      const id = p.split('/').pop()
      const conclusion = id === '52140001' ? state.mainCheckConclusion : state.workerCheckConclusion
      return send(200, {
        id: Number(id),
        repository: { full_name: 'rebelventures/rblvnt' },
        path: '.github/workflows/test.yml',
        event: 'pull_request',
        status: 'completed',
        conclusion,
        head_sha: HEAD_SHA,
        created_at: wfRunIso,
        run_started_at: wfRunIso,
        pull_requests: [],
      })
    }
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/git/commits/')) {
      const sha = p.split('/').pop()
      return commits[sha] ? send(200, commits[sha]) : send(404, { message: 'Not Found' })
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
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/deployments') {
      return send(200, [{ id: 8801, environment: 'github-pages', sha: MERGE_SHA }])
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/deployments/8801/statuses') {
      return send(200, [{ state: 'success' }])
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/pages/builds/latest') {
      return send(200, { status: 'built', commit: MERGE_SHA })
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
        return send(403, { success: false, errors: [{ message: 'Separate verifier token required' }] })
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
        return send(403, { success: false, errors: [{ message: 'Separate verifier token required' }] })
      }
      state.cfPolicyChecks += 1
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
              permission_groups: [{ id: FIXTURE_CF_WORKER_EDITOR_GROUP_ID, name: 'Individual Workers Editor' }],
            },
          ],
        },
      })
    }
    const probeMap = {
      [`/cf/accounts/${PINNED_CF_ACCOUNT_ID}/billing/profile`]: 'billing',
      '/cf/zones': 'dns_zones',
      [`/cf/accounts/${PINNED_CF_ACCOUNT_ID}/d1/database`]: 'd1_admin',
      [`/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens`]: 'account_tokens',
      [`/cf/accounts/${PINNED_CF_ACCOUNT_ID}/r2/buckets`]: 'r2_buckets',
      [`/cf/accounts/${PINNED_CF_ACCOUNT_ID}/storage/kv/namespaces`]: 'kv_namespaces',
      [`/cf/accounts/${PINNED_CF_ACCOUNT_ID}/queues`]: 'queues',
    }
    if (m === 'GET' && probeMap[p]) {
      state.cfProbeCalls.push(probeMap[p])
      return send(403, { success: false })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/settings`) {
      return send(200, {
        success: true,
        result: {
          logpush: false,
          bindings: [
            { name: 'AI', type: 'ai' },
            { name: 'OBS', type: 'd1' },
            { name: 'LAB_OWNER_SHA', type: 'secret_text' },
          ],
        },
      })
    }
    if (m === 'POST' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/versions`) {
      state.workerUploads.push({ len: raw.length })
      return send(200, { success: true, result: { id: NEW_WORKER_VERSION, number: 46, metadata: { has_preview: false } } })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/deployments`) {
      return send(200, {
        success: true,
        result: {
          deployments: [
            { id: 'dep_cur', strategy: 'percentage', versions: [{ version_id: state.activeWorkerVersion, percentage: 100 }] },
          ],
        },
      })
    }
    if (m === 'POST' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/deployments`) {
      const body = JSON.parse(raw || '{}')
      const vid = body.versions?.[0]?.version_id
      state.workerDeployments.push(body)
      if (body.versions?.[0]?.percentage === 100 && typeof vid === 'string') {
        state.activeWorkerVersion = vid
      }
      return send(200, { success: true, result: { id: `dep_${randomUUID().slice(0, 8)}`, versions: body.versions } })
    }

    // --- Worker /healthz, /mcp, /lab & Pages ---
    if (m === 'GET' && p === '/worker/healthz') {
      const isNew = state.activeWorkerVersion === NEW_WORKER_VERSION
      const st = isNew ? state.newWorkerHealthzStatus : state.prevWorkerHealthzStatus
      const sha = isNew ? state.newWorkerHealthzSha : state.prevWorkerHealthzSha
      if (st !== 200) return send(st, { error: 'unhealthy' })
      return send(200, { service: 'rblvnt.agents', version: isNew ? '1.5.0' : '1.4.0', status: 'ok', gitSha: sha })
    }
    if (m === 'POST' && p === '/worker/mcp') {
      return send(200, { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'OK' }] } })
    }
    if (m === 'POST' && p === '/worker/lab') {
      const body = JSON.parse(raw || '{}')
      state.labAuditPosts.push(body)
      return send(200, { id: 600 + state.labAuditPosts.length })
    }
    if (m === 'GET' && (p === '/pages/' || p === '/pages/lab/')) {
      return send(200, '<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"><h1>RBLVNT</h1>', 'text/html')
    }

    return send(404, { error: `Unhandled mock route ${m} ${p}` })
  })

  const baseUrl = await listenOnLoopback(server)
  return { baseUrl, state, close: () => closeServer(server) }
}

function writeKeyFiles(dir) {
  fs.mkdirSync(dir, { recursive: true })
  const runnerKeyFile = path.join(dir, 'runner-app.pem')
  const readerKeyFile = path.join(dir, 'reader-app.pem')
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
    RELEASE_LAB_BASE_URL: `${mockBaseUrl}/worker`,
    RELEASE_LAB_AUDIT_TOKEN: TEST_LAB_AUDIT_TOKEN,
    ...overrides,
  }
}

function buildBaseSpec() {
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
  }
}

test('#311/#469 CLI --print-manifest and --check-config verify pinned files and durable SQLite path', async () => {
  await withTempDir(async dir => {
    const manifestOut = execFileSync(process.execPath, [CLI_PATH, '--print-manifest'], {
      env: { PATH: process.env.PATH || '', RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT },
      encoding: 'utf8',
    })
    const manifest = JSON.parse(manifestOut)
    assert.match(manifest.manifestSha256, /^[0-9a-f]{64}$/)
    for (const f of TRUSTED_RUNNER_FILES) {
      assert.match(manifest.files[f], /^[0-9a-f]{64}$/, `Missing SHA-256 for ${f}`)
    }

    const dbPath = path.join(dir, 'state.sqlite')
    const checkOut = execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
      env: {
        PATH: process.env.PATH || '',
        RELEASE_DISPATCHER_ENABLED: 'false',
        RELEASE_RUNNER_HOST: '127.0.0.1',
        RELEASE_RUNNER_PORT: '8788',
        RELEASE_STATE_DB_PATH: dbPath,
        RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
      },
      encoding: 'utf8',
    })
    const cfg = JSON.parse(checkOut)
    assert.equal(cfg.ok, true)
    assert.equal(cfg.enabled, false)
    assert.equal(cfg.durableState, true)
    assert.equal(cfg.bindHost, '127.0.0.1')
    assert.equal(cfg.providersConfigured, false)
  })
})

test('#311/#469 CLI fails closed on ephemeral :memory: SQLite or unpinned RELEASE_DISPATCHER_ENABLED=true', () => {
  assert.throws(
    () => execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
      env: { PATH: process.env.PATH || '', RELEASE_STATE_DB_PATH: ':memory:' },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
    err => err.status !== 0 && /DURABLE_STATE_REQUIRED/.test(String(err.stderr))
  )

  assert.throws(
    () => execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
      env: {
        PATH: process.env.PATH || '',
        RELEASE_DISPATCHER_ENABLED: 'true',
        RELEASE_TRUSTED_RUNNER: 'true',
        RELEASE_STATE_DB_PATH: path.join(os.tmpdir(), 'rblvnt-unpinned-test.sqlite'),
      },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
    err => err.status !== 0 && /CODE_PIN_MISSING/.test(String(err.stderr))
  )
})

test('#311/#469/#518 disabled CLI child survives two restarts on the same durable WAL SQLite file (POSIX graceful SIGTERM / Windows forced restart)', async () => {
  await withTempDir(async dir => {
    const dbPath = path.join(dir, 'runner-restart.sqlite')

    for (let cycle = 1; cycle <= 2; cycle++) {
      const proc = await startDisabledCli(dbPath)
      let stopResult
      try {
        assert.equal(proc.info.event, 'release_runner_listening')
        assert.equal(proc.info.host, '127.0.0.1')
        assert.equal(proc.info.enabled, false)
        assert.equal(proc.info.durableState, true)
        assert.equal(proc.info.providersConfigured, false)
        assert.ok(proc.info.port > 0)

        const base = `http://127.0.0.1:${proc.info.port}`
        const healthRes = await fetch(`${base}/healthz`)
        assert.equal(healthRes.status, 200)
        const health = await healthRes.json()
        assert.equal(health.ok, true)
        assert.equal(health.enabled, false)
        assert.equal(health.status, 'DISPATCHER_DISABLED')
        assert.equal(health.durableState, true)
        assert.equal(health.pendingActivationIntents, 0)

        for (const route of ['/v1/authorizations', '/v1/releases']) {
          const mutRes = await fetch(`${base}${route}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{}',
          })
          assert.equal(mutRes.status, 503, `Cycle ${cycle} ${route} must reject with 503 while disabled`)
          const mutJson = await mutRes.json()
          assert.equal(mutJson.errorCode, 'DISPATCHER_DISABLED')
        }
      } finally {
        stopResult = await stopCli(proc.child)
      }
      assertChildSigtermExit(stopResult, `Cycle ${cycle} disabled CLI`)
      assert.ok(fs.existsSync(dbPath), `Cycle ${cycle} durable SQLite file must persist on disk`)
    }
  })
})

test('#311/#469/#518 graceful shutdown via handle.shutdown() closes server and WAL SQLite cleanly across two restarts on Windows and POSIX', async () => {
  await withTempDir(async dir => {
    const dbPath = path.join(dir, 'graceful-shutdown.sqlite')
    const disabledEnv = {
      PATH: process.env.PATH || '',
      RELEASE_DISPATCHER_ENABLED: 'false',
      RELEASE_RUNNER_HOST: '127.0.0.1',
      RELEASE_RUNNER_PORT: '0',
      RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
      RELEASE_STATE_DB_PATH: dbPath,
    }

    for (let cycle = 1; cycle <= 2; cycle++) {
      const logs = []
      const handle = await startReleaseRunnerCli({
        env: disabledEnv,
        argv: [],
        stdout: { write: s => logs.push(s) },
      })
      const base = `http://127.0.0.1:${handle.port}`
      try {
        const listenEvent = JSON.parse(logs[0])
        assert.equal(listenEvent.event, 'release_runner_listening')
        assert.equal(listenEvent.enabled, false)
        assert.equal(listenEvent.durableState, true)
        assert.equal(handle.runner.server.listening, true)

        const healthRes = await fetch(`${base}/healthz`)
        assert.equal(healthRes.status, 200)
        const health = await healthRes.json()
        assert.equal(health.status, 'DISPATCHER_DISABLED')
        assert.equal(health.durableState, true)

        const mutRes = await fetch(`${base}/v1/releases`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
        })
        assert.equal(mutRes.status, 503)
      } finally {
        await handle.shutdown()
        // Idempotent second call must resolve cleanly without error
        await handle.shutdown()
      }

      assert.equal(handle.runner.server.listening, false, `Cycle ${cycle} server must stop listening after handle.shutdown()`)
      await assert.rejects(
        () => fetch(`${base}/healthz`),
        `Cycle ${cycle} closed port must refuse connections after graceful shutdown`
      )
      assert.ok(fs.existsSync(dbPath), `Cycle ${cycle} durable SQLite file must persist after graceful shutdown`)
    }
  })
})

test('#311/#490 enabled CLI fails closed BEFORE binding on missing, shared, invalid, or unsafe provider configuration', async () => {
  await withTempDir(async dir => {
    const dbPath = path.join(dir, 'incomplete-config.sqlite')
    const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
    const sink = { write() {} }

    // 1. Pinned enabled env with zero provider vars must fail closed BEFORE binding
    const bareEnabledEnv = {
      PATH: process.env.PATH || '',
      RELEASE_DISPATCHER_ENABLED: 'true',
      RELEASE_TRUSTED_RUNNER: 'true',
      RELEASE_RUNNER_HOST: '127.0.0.1',
      RELEASE_RUNNER_PORT: '0',
      RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
      RELEASE_TRUSTED_COMMIT_SHA: PINNED_RUNNER_COMMIT,
      RELEASE_TRUSTED_MANIFEST_SHA256: manifest.manifestSha256,
      RELEASE_STATE_DB_PATH: dbPath,
    }
    await assert.rejects(
      () => startReleaseRunnerCli({ env: bareEnabledEnv, argv: [], stdout: sink }),
      err => err.code === 'PROVIDER_CONFIG_MISSING' && err.missing.includes('RELEASE_GITHUB_APP_ID')
    )
    assert.throws(
      () => execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
        env: bareEnabledEnv,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      }),
      err => err.status !== 0 && /PROVIDER_CONFIG_MISSING/.test(String(err.stderr))
    )

    // 2. Single missing dependency (RELEASE_LAB_AUDIT_TOKEN) fails closed
    const missingOneEnv = buildEnabledEnv({
      dbPath,
      codeRoot: CODE_ROOT,
      manifestSha256: manifest.manifestSha256,
      mockBaseUrl: 'http://127.0.0.1:18788',
      overrides: { RELEASE_LAB_AUDIT_TOKEN: '' },
    })
    await assert.rejects(
      () => startReleaseRunnerCli({ env: missingOneEnv, argv: [], stdout: sink }),
      err => err.code === 'PROVIDER_CONFIG_MISSING' && /RELEASE_LAB_AUDIT_TOKEN/.test(err.message)
    )

    // 3. Shared Cloudflare deploy & policy verifier token rejected fail-closed
    const sharedCfEnv = buildEnabledEnv({
      dbPath,
      codeRoot: CODE_ROOT,
      manifestSha256: manifest.manifestSha256,
      mockBaseUrl: 'http://127.0.0.1:18788',
      overrides: { RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN: TEST_CF_DEPLOY_TOKEN },
    })
    await assert.rejects(
      () => startReleaseRunnerCli({ env: sharedCfEnv, argv: [], stdout: sink }),
      err => err.code === 'SHARED_CREDENTIAL' && !err.message.includes(TEST_CF_DEPLOY_TOKEN)
    )

    // 4. Malformed RSA private key file rejected fail-closed
    const badKeyPath = path.join(dir, 'bad-key.pem')
    fs.writeFileSync(badKeyPath, 'not-a-valid-key', { mode: 0o600 })
    const badKeyEnv = buildEnabledEnv({
      dbPath,
      codeRoot: CODE_ROOT,
      manifestSha256: manifest.manifestSha256,
      mockBaseUrl: 'http://127.0.0.1:18788',
      overrides: { RELEASE_GITHUB_PRIVATE_KEY_FILE: badKeyPath },
    })
    await assert.rejects(
      () => startReleaseRunnerCli({ env: badKeyEnv, argv: [], stdout: sink }),
      err => err.code === 'INVALID_PROVIDER_CONFIG'
    )

    // 5. Non-loopback insecure HTTP provider URL rejected fail-closed
    const unsafeUrlEnv = buildEnabledEnv({
      dbPath,
      codeRoot: CODE_ROOT,
      manifestSha256: manifest.manifestSha256,
      mockBaseUrl: 'http://127.0.0.1:18788',
      overrides: { RELEASE_GITHUB_API_BASE: 'http://api.github.com' },
    })
    await assert.rejects(
      () => startReleaseRunnerCli({ env: unsafeUrlEnv, argv: [], stdout: sink }),
      err => err.code === 'UNSAFE_URL'
    )
  })
})

test('#311/#490 enabled launcher authorizes, executes full release, enforces MR01 Rulesets/data-branch isolation, and rejects unauthorized attempts', async () => {
  await withTempDir(async dir => {
    const mock = await startLauncherMockProviders()
    let handle = null
    try {
      const dbPath = path.join(dir, 'enabled-launcher.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)

      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.provisionIdentity({ actor: 'sergio-owner', role: 'owner', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      const logs = []
      const env = buildEnabledEnv({
        dbPath,
        codeRoot: CODE_ROOT,
        manifestSha256: manifest.manifestSha256,
        mockBaseUrl: mock.baseUrl,
      })

      handle = await startReleaseRunnerCli({
        env,
        argv: [],
        stdout: { write: s => logs.push(s) },
        now: () => mock.state.nowIso,
      })

      const base = `http://127.0.0.1:${handle.port}`
      const listenEvent = JSON.parse(logs[0])
      assert.equal(listenEvent.event, 'release_runner_listening')
      assert.equal(listenEvent.enabled, true)
      assert.equal(listenEvent.providersConfigured, true)

      const healthRes = await fetch(`${base}/healthz`)
      assert.equal(healthRes.status, 200)
      const health = await healthRes.json()
      assert.equal(health.ok, true)
      assert.equal(health.enabled, true)
      assert.equal(health.status, 'ready')
      assert.equal(health.durableState, true)
      assert.equal(health.codePin.manifestSha256, manifest.manifestSha256)

      const spec = buildBaseSpec()

      // Data-branch separation: dedicated data branch is prohibited as a release target
      const dataTargetRes = await signedPost(base, '/v1/authorizations', approver.credential, {
        ...spec,
        baseBranch: 'data',
      }, mock.state.nowIso)
      assert.equal(dataTargetRes.status, 400)
      assert.equal(dataTargetRes.json.errorCode, 'INVALID_BASE')

      // Self-approval rejected fail-closed
      mock.state.pr.user.login = 'rebelventures'
      const selfApproveRes = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(selfApproveRes.status, 403)
      assert.equal(selfApproveRes.json.errorCode, 'SELF_APPROVAL')
      mock.state.pr.user.login = 'geministeve'

      // Stale/mismatched head SHA rejected fail-closed
      const staleRes = await signedPost(base, '/v1/authorizations', approver.credential, {
        ...spec,
        headSha: '99'.repeat(20),
      }, mock.state.nowIso)
      assert.equal(staleRes.status, 409)
      assert.equal(staleRes.json.errorCode, 'STALE_SHA')

      // #490 exact reproduction: signed authorization succeeds HTTP 201 (no 500 at dispatcher:706!)
      const auth1 = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(auth1.status, 201)
      assert.match(auth1.json.authorizationId, /^rel_[0-9a-f]{24}$/)
      assert.equal(auth1.json.issuer, 'rebelventures')

      // Revoked authorization rejected fail-closed
      const revokeRes = await signedPost(
        base,
        `/v1/authorizations/${auth1.json.authorizationId}/revoke`,
        approver.credential,
        { reason: 'test_revoke' },
        mock.state.nowIso
      )
      assert.equal(revokeRes.status, 200)
      const revokedExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth1.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(revokedExec.status, 409)
      assert.equal(revokedExec.json.errorCode, 'AUTH_REVOKED')

      // Issue fresh authorization and verify MR01 Ruleset bypass & failed CI rejections
      const auth2 = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(auth2.status, 201)

      mock.state.rulesetDetails['30636137'] = { ...mock.state.rulesetDetails['30636137'], bypass_actors: [{ actor_id: 1 }] }
      const bypassExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth2.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(bypassExec.status, 409)
      assert.equal(bypassExec.json.errorCode, 'BYPASS_DETECTED')
      assert.equal(mock.state.workerUploads.length, 0)
      assert.equal(mock.state.mergeCalls.length, 0)
      mock.state.rulesetDetails['30636137'] = { ...RULESET_MAIN_SPEC, id: 30636137 }

      mock.state.mainCheckConclusion = 'failure'
      const failedCiExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth2.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(failedCiExec.status, 409)
      assert.equal(failedCiExec.json.errorCode, 'CI_FAILED')
      mock.state.mainCheckConclusion = 'success'

      // Authorized full release execution succeeds end-to-end through the real CLI launcher
      const okExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth2.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(okExec.status, 200)
      assert.equal(okExec.json.status, 'succeeded')
      assert.equal(okExec.json.workerVersionId, NEW_WORKER_VERSION)
      assert.equal(okExec.json.mergeSha, MERGE_SHA)
      assert.equal(mock.state.activeWorkerVersion, NEW_WORKER_VERSION)
      assert.ok(mock.state.ghInstallationChecks >= 1)
      assert.ok(mock.state.cfPolicyChecks >= 1)
      assert.equal(mock.state.cfProbeCalls.length, 7)
      assert.equal(mock.state.mintedTokens.length, mock.state.revokedTokens.length)
      assert.ok(mock.state.labAuditPosts.length >= 3, 'Expected Lab audit receipts for rejected and succeeded attempts')
      assert.ok(
        mock.state.labAuditPosts.some(p => /Release audit \[succeeded\]/.test(p.args.note)),
        'Expected succeeded Lab audit receipt'
      )
      assert.ok(
        mock.state.labAuditPosts.some(p => /BYPASS_DETECTED/.test(p.args.note)),
        'Expected BYPASS_DETECTED Lab audit receipt'
      )
      assert.ok(
        mock.state.labAuditPosts.some(p => /CI_FAILED/.test(p.args.note)),
        'Expected CI_FAILED Lab audit receipt'
      )
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(TEST_CF_DEPLOY_TOKEN))
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(TEST_LAB_AUDIT_TOKEN))

      // Single-use replay rejected fail-closed
      const replayExec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth2.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(replayExec.status, 409)
      assert.equal(replayExec.json.errorCode, 'AUTH_REPLAY')
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

test('#311/#490 enabled launcher automatically rolls back Worker traffic and logs audit receipt on post-switch /healthz 500', async () => {
  await withTempDir(async dir => {
    const mock = await startLauncherMockProviders({ newWorkerHealthzStatus: 500 })
    let handle = null
    try {
      const dbPath = path.join(dir, 'enabled-rollback.sqlite')
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)

      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      handle = await startReleaseRunnerCli({
        env: buildEnabledEnv({
          dbPath,
          codeRoot: CODE_ROOT,
          manifestSha256: manifest.manifestSha256,
          mockBaseUrl: mock.baseUrl,
        }),
        argv: [],
        stdout: { write() {} },
        now: () => mock.state.nowIso,
      })

      const base = `http://127.0.0.1:${handle.port}`
      const spec = buildBaseSpec()
      const auth = await signedPost(base, '/v1/authorizations', approver.credential, spec, mock.state.nowIso)
      assert.equal(auth.status, 201)

      const exec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth.json.authorizationId,
      }, mock.state.nowIso)
      assert.equal(exec.status, 502)
      assert.equal(exec.json.errorCode, 'MISSING_RECEIPT')
      assert.equal(exec.json.rollback.triggered, true)
      assert.equal(exec.json.rollback.ok, true)
      assert.equal(exec.json.rollback.actions[0].restoredVersionId, PREV_WORKER_VERSION)
      assert.equal(mock.state.activeWorkerVersion, PREV_WORKER_VERSION)
      assert.equal(mock.state.mergeCalls.length, 0)
      assert.equal(mock.state.labAuditPosts.length, 1)
      assert.match(mock.state.labAuditPosts[0].args.note, /Rollback: ok/)
      assert.match(mock.state.labAuditPosts[0].args.note, new RegExp(`rollback_worker:ok:${PREV_WORKER_VERSION}`))
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

test('#311/#490/#518 isolated OS child process from staged 7-file pinned root accepts signed authorization using private key file', async () => {
  await withTempDir(async dir => {
    const mock = await startLauncherMockProviders()
    try {
      const stagedRoot = path.join(dir, 'trusted-runner-opt')
      const stagedScripts = path.join(stagedRoot, 'scripts')
      fs.mkdirSync(stagedScripts, { recursive: true })
      for (const f of [...TRUSTED_RUNNER_FILES, 'release-runner-cli.mjs']) {
        fs.copyFileSync(path.join(SCRIPTS_DIR, f), path.join(stagedScripts, f))
      }
      const manifest = computeTrustedCodeManifest(stagedScripts, stagedRoot)
      const pemPath = path.join(dir, 'gh-app.pem')
      fs.writeFileSync(pemPath, TEST_APP_PRIVATE_KEY_PEM, { mode: 0o600 })
      const readerPemPath = path.join(dir, 'gh-reader.pem')
      fs.writeFileSync(readerPemPath, TEST_READER_PRIVATE_KEY_PEM, { mode: 0o600 })

      const dbPath = path.join(dir, 'child-enabled.sqlite')
      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: mock.state.nowIso })
      idStore.close()

      const childEnv = buildEnabledEnv({
        dbPath,
        codeRoot: stagedRoot,
        manifestSha256: manifest.manifestSha256,
        mockBaseUrl: mock.baseUrl,
        overrides: {
          RELEASE_GITHUB_PRIVATE_KEY_FILE: pemPath,
          RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: readerPemPath,
        },
      })

      const proc = await startCliProcess(path.join(stagedScripts, 'release-runner-cli.mjs'), childEnv)
      let stopResult
      let authId
      try {
        assert.equal(proc.info.event, 'release_runner_listening')
        assert.equal(proc.info.enabled, true)
        assert.equal(proc.info.durableState, true)
        assert.equal(proc.info.providersConfigured, true)

        const base = `http://127.0.0.1:${proc.info.port}`
        const healthRes = await fetch(`${base}/healthz`)
        assert.equal(healthRes.status, 200)
        const health = await healthRes.json()
        assert.equal(health.enabled, true)
        assert.equal(health.status, 'ready')

        const authRes = await signedPost(base, '/v1/authorizations', approver.credential, buildBaseSpec(), new Date().toISOString())
        assert.equal(authRes.status, 201)
        assert.equal(authRes.json.issuer, 'rebelventures')
        authId = authRes.json.authorizationId
      } finally {
        stopResult = await stopCli(proc.child)
      }

      assertChildSigtermExit(stopResult, 'Staged enabled CLI child')

      // Verify WAL-persisted authorization remains readable after child termination
      const verifyStore = new SqliteReleaseStateStore(dbPath)
      try {
        const saved = verifyStore.get(authId)
        assert.ok(saved, 'Authorization must persist cleanly in durable SQLite after child exit')
        assert.equal(saved.issuer, 'rebelventures')
      } finally {
        verifyStore.close()
      }
    } finally {
      await mock.close()
    }
  })
})

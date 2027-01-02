#!/usr/bin/env node
/**
 * Comprehensive OS Node 24 synthetic regression suite for dual-mode disabled.cjs (MR02 / #311).
 *
 * Uses synthetic credentials, isolated SQLite, and loopback mocks only. Zero live mutations.
 * Covers every required regression scenario:
 * 1. Live 127.0.0.1:8788 ECONNREFUSED before & after all tests.
 * 2. Disabled-mode compatibility (--print-manifest, --check-config, default disabled boot -> 503).
 * 3. Missing, expired, malformed, smuggled-field, excessive-TTL/runtime, tampered, pin-mismatched,
 *    revoked-identity, requestor self-activation, and replayed window tickets.
 * 4. Valid authorized activation + independent per-release authorization enforcement +
 *    TWO distinct synthetic releases (#901, #903) + automatic Worker rollback (#905) +
 *    replay protection + Lab audit receipts.
 * 5. Process crash (SIGKILL), interruption, restart return-to-disabled, and abandoned Owner session timeout.
 * 6. Shutdown failure, port-still-open fail-closed, and hung-shutdown hard abort watchdog.
 * 7. Concurrent activation rejection (same ticket atomic replay + distinct ticket PORT_IN_USE).
 * 8. Security & integrity guards (NODE_OPTIONS, tampered PR #68 file, admin/SYSTEM/wrong live account, non-8788).
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { spawn, spawnSync } from 'node:child_process'
import { createHash, createHmac, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'

const require = createRequire(import.meta.url)
const HERE = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(HERE, '..', '..')
const LAUNCHER_DIR = path.join(REPO_ROOT, 'scripts', 'nukie-dual-mode-launcher')
const LAUNCHER_PATH = path.join(LAUNCHER_DIR, 'disabled.cjs')
const RUNBOOK_PATH = path.join(LAUNCHER_DIR, 'RUNBOOK.md')
const EXAMPLE_CFG_PATH = path.join(LAUNCHER_DIR, 'provider-config.example.json')
const PR69_DIR = path.join(REPO_ROOT, 'scripts', 'nukie-pr68-reconcile')
const PINNED_PR68_SRC = path.join(REPO_ROOT, 'scripts')
const PINNED_PR68_FILES = [
  'release-dispatcher.mjs',
  'release-identities.mjs',
  'release-credentials.mjs',
  'release-adapters.mjs',
  'release-runner.mjs',
  'release-bootstrap-specs.mjs',
  'release-runner-cli.mjs',
]
const launcher = require(LAUNCHER_PATH)

function getFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port
      srv.close(() => resolve(port))
    })
  })
}

async function createSyntheticFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-dual-launcher-test-'))
  const codeRoot = path.join(root, 'opt-rblvnt-release-runner')
  const dataRoot = path.join(root, 'programdata-rblvnt-release-runner')
  const scriptsDir = path.join(codeRoot, 'scripts')
  fs.mkdirSync(scriptsDir, { recursive: true })
  fs.mkdirSync(path.join(codeRoot, 'github-keys'), { recursive: true })
  fs.mkdirSync(path.join(codeRoot, 'cf-deploy'), { recursive: true })
  fs.mkdirSync(path.join(codeRoot, 'cf-verifier'), { recursive: true })
  fs.mkdirSync(path.join(dataRoot, 'secrets'), { recursive: true })

  for (const name of PINNED_PR68_FILES) {
    fs.copyFileSync(path.join(PINNED_PR68_SRC, name), path.join(scriptsDir, name))
  }

  const genPem = () => generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  }).privateKey

  const cfDeployToken = `cf_synth_deploy_${randomBytes(16).toString('hex')}`
  const cfVerifierToken = `cf_synth_verifier_${randomBytes(16).toString('hex')}`
  const labAuditToken = `lab_synth_commenter_${randomBytes(20).toString('hex')}`

  fs.writeFileSync(path.join(codeRoot, 'github-keys', 'runner.pem'), genPem(), 'utf8')
  fs.writeFileSync(path.join(codeRoot, 'github-keys', 'reader.pem'), genPem(), 'utf8')
  fs.writeFileSync(path.join(codeRoot, 'cf-deploy', 'worker.txt'), cfDeployToken, 'utf8')
  fs.writeFileSync(path.join(codeRoot, 'cf-deploy', 'token-id.txt'), '11111111111111111111111111111111', 'utf8')
  fs.writeFileSync(path.join(codeRoot, 'cf-verifier', 'policy-read.txt'), cfVerifierToken, 'utf8')
  fs.writeFileSync(path.join(dataRoot, 'secrets', 'lab-audit-token.txt'), labAuditToken, 'utf8')

  fs.writeFileSync(path.join(codeRoot, 'provider-config.json'), JSON.stringify({
    githubAppId: '900001',
    githubInstallationId: '900011',
    githubReaderAppId: '900002',
    githubReaderInstallationId: '900012',
    cloudflareAccountId: '00000000000000000000000000000001',
    cloudflareWorkerEditorPermissionGroupId: '22222222222222222222222222222222',
    cloudflareWorkerResourceKey: 'com.cloudflare.edge.worker.script.rblvnt-agents',
  }, null, 2), 'utf8')

  const dbPath = path.join(dataRoot, 'state.sqlite')
  const { ReleaseIdentityStore } = await import(pathToFileURL(path.join(scriptsDir, 'release-identities.mjs')).href)
  const store = new ReleaseIdentityStore(dbPath)
  let reqCred, aprCred, ownCred
  try {
    reqCred = store.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 7, createdBy: 'test' }).credential
    aprCred = store.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 7, createdBy: 'test' }).credential
    ownCred = store.provisionIdentity({ actor: 'sergio-owner', role: 'owner', ttlDays: 7, createdBy: 'test' }).credential
  } finally {
    store.close()
  }

  return {
    root,
    codeRoot,
    dataRoot,
    dbPath,
    ticketPath: path.join(dataRoot, 'release-window.json'),
    receiptPath: path.join(dataRoot, 'shutdown-receipt.json'),
    reqCred,
    aprCred,
    ownCred,
    cfDeployToken,
    cfVerifierToken,
    labAuditToken,
    cleanup: () => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }),
  }
}

function makeSignedTicket(fx, overrides = {}) {
  const now = Date.now()
  return launcher.signWindowTicket({
    credential: fx.aprCred,
    actor: 'rebelventures',
    role: 'approver',
    windowId: `win-${randomBytes(6).toString('hex')}`,
    nonce: `win-nonce-${randomBytes(10).toString('hex')}`,
    issuedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 10 * 60 * 1000).toISOString(),
    maxRuntimeSec: 60,
    targetPort: 8788,
    ...overrides,
  })
}

async function signedPost(origin, pathname, credential, bodyObj) {
  const rawBody = JSON.stringify(bodyObj)
  const timestamp = new Date().toISOString()
  const nonce = `req-${randomBytes(12).toString('hex')}`
  const bodyHash = createHash('sha256').update(rawBody, 'utf8').digest('hex')
  const sig = createHmac('sha256', credential).update(`POST\n${pathname}\n${timestamp}\n${nonce}\n${bodyHash}`, 'utf8').digest('hex')
  const res = await fetch(`${origin}${pathname}`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${credential}`,
      'Content-Type': 'application/json',
      'X-Release-Timestamp': timestamp,
      'X-Release-Nonce': nonce,
      'X-Release-Signature': sig,
    },
    body: rawBody,
  })
  return { status: res.status, ok: res.ok, json: await res.json() }
}

function spawnLauncher(fx, { port, endpoints = null, extraArgs = [] }) {
  const args = [
    LAUNCHER_PATH,
    fx.dbPath,
    '--synthetic-mode',
    '--code-root', fx.codeRoot,
    '--data-root', fx.dataRoot,
    '--port', String(port),
    ...extraArgs,
  ]
  if (endpoints) {
    args.push(
      '--github-api-base', endpoints.RELEASE_GITHUB_API_BASE,
      '--cloudflare-api-base', endpoints.RELEASE_CLOUDFLARE_API_BASE,
      '--worker-origin', endpoints.RELEASE_WORKER_ORIGIN,
      '--pages-origin', endpoints.RELEASE_PAGES_ORIGIN,
      '--lab-base-url', endpoints.RELEASE_LAB_BASE_URL,
    )
  }
  return spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
}

function waitForEvent(child, eventName, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let out = ''
    let err = ''
    const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${eventName}: ${err || out}`)), timeoutMs)
    child.stdout.on('data', chunk => {
      out += chunk.toString('utf8')
      for (const line of out.split(/\r?\n/)) {
        const t = line.trim()
        if (!t.startsWith('{')) continue
        try {
          const ev = JSON.parse(t)
          if (ev.event === eventName) {
            clearTimeout(timer)
            resolve(ev)
            return
          }
        } catch {}
      }
    })
    child.stderr.on('data', chunk => { err += chunk.toString('utf8') })
    child.once('exit', code => {
      clearTimeout(timer)
      reject(new Error(`Process exited (${code}) before ${eventName}: ${err || out}`))
    })
  })
}

/**
 * Full loopback provider mock supporting:
 * - Two Pages PRs (#901, #903) with independent approvals
 * - One Worker PR (#905 on rblvnt.agents) whose post-deploy smoke fails -> automatic Cloudflare Worker rollback!
 */
async function startFullProviderMock({ cfDeployToken, cfVerifierToken, labAuditToken }) {
  const adapters = await import(pathToFileURL(path.join(PINNED_PR68_SRC, 'release-adapters.mjs')).href)
  const makeRuleset = (id, name, ref, ctx) => ({
    id,
    name,
    target: 'branch',
    enforcement: 'active',
    updated_at: '2026-12-28T00:00:00.000Z',
    conditions: { ref_name: { include: [ref], exclude: [] } },
    rules: [
      { type: 'pull_request', parameters: { required_approving_review_count: 1, dismiss_stale_reviews_on_push: true, require_last_push_approval: true } },
      { type: 'required_status_checks', parameters: { strict_required_status_checks_policy: true, required_status_checks: [{ context: ctx, integration_id: 15368 }] } },
      { type: 'non_fast_forward' },
      { type: 'deletion' },
    ],
  })
  const mainRs = makeRuleset(30636137, 'protect-main', 'refs/heads/main', 'main-tests')
  const workerRs = makeRuleset(30636166, 'protect-worker', 'refs/heads/rblvnt.agents', 'worker-tests')
  const mainRsVer = adapters.computeRulesetVersionRecord(mainRs)
  const workerRsVer = adapters.computeRulesetVersionRecord(workerRs)

  const PR1_BASE = '1000000000000000000000000000000000000000'
  const PR1_HEAD = '1111111111111111111111111111111111111901'
  const PR1_INTEG = '2222222222222222222222222222222222221901'
  const PR1_MERGE = '3333333333333333333333333333333333331901'

  const PR2_BASE = PR1_MERGE
  const PR2_HEAD = '4444444444444444444444444444444444441903'
  const PR2_INTEG = '5555555555555555555555555555555555551903'
  const PR2_MERGE = '6666666666666666666666666666666666661903'

  const PR3_BASE = '7000000000000000000000000000000000000000'
  const PR3_HEAD = '7111111111111111111111111111111111111905'
  const PR3_INTEG = '7222222222222222222222222222222222221905'
  const PREV_WORKER_VER = 'aaaaaaaa-1111-2222-3333-444444444444'
  const NEW_BAD_WORKER_VER = 'bbbbbbbb-1111-2222-3333-444444444444'
  const MOCK_WRANGLER_SAFE = JSON.stringify({
    name: 'rblvnt-agents',
    main: 'worker.js',
    d1_databases: [{ binding: 'OBS', database_name: 'rblvnt-observatory', database_id: '358a8eb5-f8cb-42df-937a-c68c31be9ad9' }],
    compatibility_date: '2026-12-18',
    workers_dev: true,
    preview_urls: false,
    ai: { binding: 'AI' },
    triggers: { crons: [] },
    vars: { AI_BRIEF_ENABLED: 'false' },
  }, null, 2)
  const MOCK_MODULES_SAFE = {
    'worker.js': `import { labResearchQueue } from './lab-research-registry.js'\nimport { labCounts } from './lab-queue.js'\nconst cfg = { model:'openrouter/free', provider:{max_price:{prompt:0,completion:0,request:0}}, redirect:'error' }\nexport default { async fetch() { return Response.json({ ok: true, cfg, labResearchQueue, labCounts }) } }\n`,
    'lab-research-registry.js': 'export function labResearchQueue() { return { counts: {} } }\n',
    'lab-queue.js': 'export function labCounts() { return { open: 0 } }\n',
  }
  const WORKER_ARTIFACT_DIGEST = adapters.computeWorkerBundleDigest({ wranglerJsonc: MOCK_WRANGLER_SAFE, modules: MOCK_MODULES_SAFE })
  const repoFiles = {
    'rblvnt.agents/wrangler.jsonc': MOCK_WRANGLER_SAFE,
    'rblvnt.agents/worker.js': MOCK_MODULES_SAFE['worker.js'],
    'rblvnt.agents/lab-research-registry.js': MOCK_MODULES_SAFE['lab-research-registry.js'],
    'rblvnt.agents/lab-queue.js': MOCK_MODULES_SAFE['lab-queue.js'],
  }

  const state = {
    branchHeads: { main: PR1_BASE, 'rblvnt.agents': PR3_BASE },
    activeWorkerVersion: PREV_WORKER_VER,
    workerDeployments: [],
    prs: {
      901: { number: 901, state: 'open', merged: false, merge_commit_sha: PR1_INTEG, draft: false, mergeable: true, user: { login: 'geministeve' }, head: { sha: PR1_HEAD }, base: { ref: 'main', sha: PR1_BASE } },
      903: { number: 903, state: 'open', merged: false, merge_commit_sha: PR2_INTEG, draft: false, mergeable: true, user: { login: 'geministeve' }, head: { sha: PR2_HEAD }, base: { ref: 'main', sha: PR2_BASE } },
      905: { number: 905, state: 'open', merged: false, merge_commit_sha: PR3_INTEG, draft: false, mergeable: true, user: { login: 'geministeve' }, head: { sha: PR3_HEAD }, base: { ref: 'rblvnt.agents', sha: PR3_BASE } },
    },
    reviews: {
      901: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR1_HEAD }],
      903: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR2_HEAD }],
      905: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: PR3_HEAD }],
    },
    checkRuns: {
      [PR1_HEAD]: [{ id: 8101, name: 'main-tests', status: 'completed', conclusion: 'success', head_sha: PR1_HEAD, app: { slug: 'github-actions' }, details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/8101001/job/8101' }],
      [PR2_HEAD]: [{ id: 8103, name: 'main-tests', status: 'completed', conclusion: 'success', head_sha: PR2_HEAD, app: { slug: 'github-actions' }, details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/8103001/job/8103' }],
      [PR3_HEAD]: [{ id: 8105, name: 'worker-tests', status: 'completed', conclusion: 'success', head_sha: PR3_HEAD, app: { slug: 'github-actions' }, details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/8105001/job/8105' }],
    },
    workflowRuns: {
      '8101001': { id: 8101001, repository: { full_name: 'rebelventures/rblvnt' }, path: '.github/workflows/test.yml', event: 'pull_request', status: 'completed', conclusion: 'success', head_sha: PR1_HEAD, created_at: '2026-12-29T18:00:30Z', run_started_at: '2026-12-29T18:00:32Z', pull_requests: [{ number: 901, head: { sha: PR1_HEAD }, base: { ref: 'main', sha: PR1_BASE } }] },
      '8103001': { id: 8103001, repository: { full_name: 'rebelventures/rblvnt' }, path: '.github/workflows/test.yml', event: 'pull_request', status: 'completed', conclusion: 'success', head_sha: PR2_HEAD, created_at: '2026-12-29T18:05:30Z', run_started_at: '2026-12-29T18:05:32Z', pull_requests: [{ number: 903, head: { sha: PR2_HEAD }, base: { ref: 'main', sha: PR2_BASE } }] },
      '8105001': { id: 8105001, repository: { full_name: 'rebelventures/rblvnt' }, path: '.github/workflows/test.yml', event: 'pull_request', status: 'completed', conclusion: 'success', head_sha: PR3_HEAD, created_at: '2026-12-29T18:10:30Z', run_started_at: '2026-12-29T18:10:32Z', pull_requests: [{ number: 905, head: { sha: PR3_HEAD }, base: { ref: 'rblvnt.agents', sha: PR3_BASE } }] },
    },
    commits: {
      [PR1_BASE]: { sha: PR1_BASE, tree: { sha: 'a0'.repeat(20) }, parents: [], committer: { date: '2026-12-29T17:50:00Z' } },
      [PR1_INTEG]: { sha: PR1_INTEG, tree: { sha: 'a1'.repeat(20) }, parents: [{ sha: PR1_BASE }, { sha: PR1_HEAD }], committer: { date: '2026-12-29T18:00:00Z' } },
      [PR1_MERGE]: { sha: PR1_MERGE, tree: { sha: 'a2'.repeat(20) }, parents: [{ sha: PR1_BASE }, { sha: PR1_HEAD }], committer: { date: '2026-12-29T18:01:00Z' } },
      [PR2_INTEG]: { sha: PR2_INTEG, tree: { sha: 'b1'.repeat(20) }, parents: [{ sha: PR2_BASE }, { sha: PR2_HEAD }], committer: { date: '2026-12-29T18:05:00Z' } },
      [PR2_MERGE]: { sha: PR2_MERGE, tree: { sha: 'b2'.repeat(20) }, parents: [{ sha: PR2_BASE }, { sha: PR2_HEAD }], committer: { date: '2026-12-29T18:06:00Z' } },
      [PR3_BASE]: { sha: PR3_BASE, tree: { sha: 'c0'.repeat(20) }, parents: [], committer: { date: '2026-12-29T17:50:00Z' } },
      [PR3_INTEG]: { sha: PR3_INTEG, tree: { sha: 'c1'.repeat(20) }, parents: [{ sha: PR3_BASE }, { sha: PR3_HEAD }], committer: { date: '2026-12-29T18:10:00Z' } },
    },
    merges: [],
    labPosts: [],
  }
  let nextLab = 9601
  const CF_ACCT = '00000000000000000000000000000001'
  const cfTokenExpiresOn = new Date(Date.now() + 30 * 86400000).toISOString()

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    const p = u.pathname
    const m = (req.method || 'GET').toUpperCase()
    const chunks = []
    for await (const c of req) chunks.push(c)
    const raw = Buffer.concat(chunks).toString('utf8')
    const send = (st, body, ct = 'application/json') => { res.writeHead(st, { 'Content-Type': ct }); res.end(typeof body === 'string' ? body : JSON.stringify(body)) }

    // GitHub API mock
    if (m === 'GET' && p === '/gh/app/installations/900011') return send(200, { id: 900011, app_id: 900001, account: { login: 'rebelventures' }, suspended_at: null, repository_selection: 'selected', permissions: { contents: 'write', pull_requests: 'write', checks: 'read', metadata: 'read' } })
    if (m === 'GET' && p === '/gh/app/installations/900012') return send(200, { id: 900012, app_id: 900002, account: { login: 'rebelventures' }, suspended_at: null, repository_selection: 'selected', permissions: { actions: 'read', checks: 'read', contents: 'read', metadata: 'read', pull_requests: 'read' } })
    if (m === 'POST' && p.startsWith('/gh/app/installations/') && p.endsWith('/access_tokens')) {
      const isReader = p.includes('/900012/')
      return send(201, { token: `synth_${randomUUID().replace(/-/g, '')}`, expires_at: new Date(Date.now() + 55 * 60000).toISOString(), repository_selection: 'selected', repositories: [{ full_name: 'rebelventures/rblvnt' }], permissions: isReader ? { actions: 'read', checks: 'read', contents: 'read', metadata: 'read', pull_requests: 'read' } : { contents: 'write', pull_requests: 'write', checks: 'read', metadata: 'read' } })
    }
    if (m === 'DELETE' && p === '/gh/installation/token') return send(204, '')
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/git/ref/heads/main') return send(200, { ref: 'refs/heads/main', object: { sha: state.branchHeads.main } })
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/git/ref/heads/rblvnt.agents') return send(200, { ref: 'refs/heads/rblvnt.agents', object: { sha: state.branchHeads['rblvnt.agents'] } })
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/pulls\/(\d+)$/)) return send(200, state.prs[Number(RegExp.$1)] || { message: 'Not Found' })
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/pulls\/(\d+)\/reviews$/)) return send(200, state.reviews[Number(RegExp.$1)] || [])
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/pulls\/(\d+)\/files$/)) {
      return send(200, [{ filename: 'src/index.js', status: 'modified', additions: 2, deletions: 1, patch: '@@ -1 +1 @@\n-old\n+new' }])
    }
    if (m === 'GET' && p === '/gh/repos/rebelventures/rblvnt/rulesets') return send(200, [{ id: mainRs.id, name: mainRs.name, enforcement: 'active' }, { id: workerRs.id, name: workerRs.name, enforcement: 'active' }])
    if (m === 'GET' && p === `/gh/repos/rebelventures/rblvnt/rulesets/${mainRs.id}`) return send(200, mainRs)
    if (m === 'GET' && p === `/gh/repos/rebelventures/rblvnt/rulesets/${workerRs.id}`) return send(200, workerRs)
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/commits\/([a-f0-9]{40})\/check-runs$/)) return send(200, { check_runs: state.checkRuns[RegExp.$1] || [] })
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/actions\/runs\/(\d+)$/)) return send(200, state.workflowRuns[RegExp.$1])
    if (m === 'GET' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/git\/commits\/([a-f0-9]{40})$/)) return send(200, state.commits[RegExp.$1])
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/contents/')) {
      const fp = p.slice('/gh/repos/rebelventures/rblvnt/contents/'.length).split('/').map(decodeURIComponent).join('/')
      const content = repoFiles[fp]
      if (content === undefined) return send(404, { message: 'Not Found' })
      return send(200, { type: 'file', encoding: 'base64', content: Buffer.from(content, 'utf8').toString('base64') })
    }
    if (m === 'PUT' && p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/pulls\/(\d+)\/merge$/)) {
      const n = Number(RegExp.$1)
      const mergeSha = n === 901 ? PR1_MERGE : PR2_MERGE
      state.prs[n].merged = true
      state.prs[n].state = 'closed'
      state.branchHeads.main = mergeSha
      state.merges.push({ prNumber: n, mergeSha })
      return send(200, { merged: true, sha: mergeSha })
    }

    // Cloudflare API mock (for Worker deploy + automatic rollback on smoke failure)
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/tokens/verify`) {
      if (req.headers.authorization !== `Bearer ${cfDeployToken}`) return send(401, { success: false })
      return send(200, { success: true, result: { id: '11111111111111111111111111111111', status: 'active', expires_on: cfTokenExpiresOn } })
    }
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/tokens/permission_groups`) {
      return send(200, { success: true, result: [{ id: '22222222222222222222222222222222', name: 'Individual Workers Editor', scopes: ['com.cloudflare.edge.worker.script'] }] })
    }
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/tokens/11111111111111111111111111111111`) {
      if (req.headers.authorization !== `Bearer ${cfVerifierToken}`) return send(401, { success: false })
      return send(200, {
        success: true,
        result: {
          id: '11111111111111111111111111111111',
          status: 'active',
          expires_on: cfTokenExpiresOn,
          policies: [{
            effect: 'allow',
            permission_groups: [{ id: '22222222222222222222222222222222', name: 'Individual Workers Editor' }],
            resources: { [`com.cloudflare.api.account.${CF_ACCT}`]: { 'com.cloudflare.edge.worker.script.rblvnt-agents': '*' } },
          }],
        },
      })
    }
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/workers/workers/rblvnt-agents`) {
      return send(200, { success: true, result: { id: '33333333333333333333333333333333', name: 'rblvnt-agents' } })
    }
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/workers/scripts/rblvnt-agents/settings`) {
      return send(200, { success: true, result: { compatibility_date: '2026-12-18', bindings: [{ type: 'd1', name: 'OBS', id: '358a8eb5-f8cb-42df-937a-c68c31be9ad9' }, { type: 'ai', name: 'AI' }, { type: 'plain_text', name: 'AI_BRIEF_ENABLED', text: 'false' }] } })
    }
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/workers/scripts/rblvnt-agents/schedules`) {
      return send(200, { success: true, result: { schedules: [] } })
    }
    if (m === 'GET' && p === `/cf/client/v4/accounts/${CF_ACCT}/workers/scripts/rblvnt-agents/deployments`) {
      return send(200, { success: true, result: { deployments: [{ id: 'dep-cur', versions: [{ version_id: state.activeWorkerVersion, percentage: 100 }] }] } })
    }
    if (m === 'POST' && p === `/cf/client/v4/accounts/${CF_ACCT}/workers/scripts/rblvnt-agents/versions`) {
      return send(200, { success: true, result: { id: NEW_BAD_WORKER_VER } })
    }
    if (m === 'POST' && p === `/cf/client/v4/accounts/${CF_ACCT}/workers/scripts/rblvnt-agents/deployments`) {
      const parsed = JSON.parse(raw || '{}')
      const targetVer = parsed?.versions?.[0]?.version_id
      state.activeWorkerVersion = targetVer
      state.workerDeployments.push(targetVer)
      return send(200, { success: true, result: { id: `dep-${state.workerDeployments.length}`, versions: [{ version_id: targetVer, percentage: 100 }] } })
    }
    if (m === 'GET' && (p === `/cf/client/v4/accounts/${CF_ACCT}/d1/database` || p === `/cf/client/v4/accounts/${CF_ACCT}/storage/kv/namespaces` || p === `/cf/client/v4/accounts/${CF_ACCT}/r2/buckets` || p === `/cf/client/v4/accounts/${CF_ACCT}/queues` || p === `/cf/client/v4/zones` || p === `/cf/client/v4/accounts/${CF_ACCT}/billing/profile` || p === `/cf/client/v4/accounts/${CF_ACCT}/tokens`)) {
      return send(403, { success: false, errors: [{ code: 10000, message: 'Forbidden' }] })
    }

    // Worker /healthz fails when NEW_BAD_WORKER_VER is active (triggers automatic rollback!), succeeds on PREV_WORKER_VER!
    if (m === 'GET' && p === '/healthz') {
      if (state.activeWorkerVersion === NEW_BAD_WORKER_VER) {
        return send(503, { status: 'error', service: 'rblvnt.agents', gitSha: PR3_HEAD, simulatedFailure: true })
      }
      return send(200, { status: 'ok', service: 'rblvnt.agents', gitSha: PR3_BASE, versionId: state.activeWorkerVersion })
    }
    if (m === 'POST' && p === '/mcp') {
      return send(200, { jsonrpc: '2.0', id: 1, result: { isError: false, content: [{ type: 'text', text: 'self_help ok (mock)' }] } })
    }
    if (m === 'GET' && (p === '/' || p === '/lab/')) {
      return send(200, '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head><body>ok</body></html>', 'text/html')
    }
    if (m === 'POST' && p === '/lab') {
      if (req.headers.authorization !== `Bearer ${labAuditToken}`) return send(401, { error: 'Unauthorized' })
      const body = JSON.parse(raw || '{}')
      if (body?.op !== 'add' || body?.args?.kind !== 'comment' || Number(body?.args?.parent) !== 311) return send(403, { error: 'Forbidden' })
      const id = nextLab++
      state.labPosts.push({ id, title: body.args.title, note: body.args.note })
      return send(200, { id, actor: 'nukie-audit-synth', actorRole: 'commenter' })
    }
    return send(404, { error: `Unhandled ${m} ${p}` })
  })

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    state,
    mainRsVer,
    workerRsVer,
    prevWorkerVer: 'aaaaaaaa-1111-2222-3333-444444444444',
    badWorkerVer: 'bbbbbbbb-1111-2222-3333-444444444444',
    workerArtifactDigest: WORKER_ARTIFACT_DIGEST,
    pr1: { prNumber: 901, headSha: PR1_HEAD, baseSha: PR1_BASE, integrationSha: PR1_INTEG, mergeSha: PR1_MERGE },
    pr2: { prNumber: 903, headSha: PR2_HEAD, baseSha: PR2_BASE, integrationSha: PR2_INTEG, mergeSha: PR2_MERGE },
    pr3: { prNumber: 905, headSha: PR3_HEAD, baseSha: PR3_BASE, integrationSha: PR3_INTEG },
    close: () => new Promise(resolve => server.close(resolve)),
  }
}

test('1. Production port 127.0.0.1:8788 is closed before all tests', async () => {
  const res = await launcher.checkPortClosed(8788)
  assert.equal(res.closed, true, `Expected 8788 closed, got ${res.detail}`)
})

test('2. Disabled-mode compatibility: --print-manifest, --check-config (ignores ticket) & default disabled boot (503)', async () => {
  const fx = await createSyntheticFixture()
  const port = await getFreeLoopbackPort()
  let child = null
  try {
    // 2a. --print-manifest
    const pm = spawnSync(process.execPath, [LAUNCHER_PATH, fx.dbPath, '--synthetic-mode', '--code-root', fx.codeRoot, '--data-root', fx.dataRoot, '--print-manifest'], { encoding: 'utf8', windowsHide: true })
    assert.equal(pm.status, 0, pm.stderr)
    assert.equal(JSON.parse(pm.stdout).manifestSha256, launcher.PINNED_MANIFEST_SHA256)

    // 2b. --check-config ALWAYS stays disabled and NEVER consumes a ticket file!
    fs.writeFileSync(fx.ticketPath, JSON.stringify(makeSignedTicket(fx, { targetPort: port })), 'utf8')
    const cc = spawnSync(process.execPath, [LAUNCHER_PATH, fx.dbPath, '--synthetic-mode', '--code-root', fx.codeRoot, '--data-root', fx.dataRoot, '--port', String(port), '--check-config'], { encoding: 'utf8', windowsHide: true })
    assert.equal(cc.status, 0, cc.stderr)
    const ccJson = JSON.parse(cc.stdout)
    assert.equal(ccJson.ok, true)
    assert.equal(ccJson.enabled, false)
    assert.equal(ccJson.durableState, true)
    assert.equal(ccJson.providersConfigured, false)
    assert.equal(fs.existsSync(fx.ticketPath), true, '--check-config must NOT consume release-window.json')
    fs.unlinkSync(fx.ticketPath)

    // 2c. Default start with NO release-window.json boots Disabled (DISPATCHER_DISABLED, HTTP 503 on writes)
    child = spawnLauncher(fx, { port })
    const listening = await waitForEvent(child, 'release_runner_listening')
    assert.equal(listening.enabled, false)
    const hz = await (await fetch(`http://127.0.0.1:${port}/healthz`)).json()
    assert.equal(hz.enabled, false)
    assert.equal(hz.status, 'DISPATCHER_DISABLED')
    const wr = await fetch(`http://127.0.0.1:${port}/v1/releases`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
    assert.equal(wr.status, 503)
    child.kill()
    await new Promise(resolve => child.once('exit', resolve))
    assert.equal((await launcher.checkPortClosed(port)).closed, true)
  } finally {
    try { if (child && child.exitCode === null) child.kill('SIGKILL') } catch {}
    fx.cleanup()
  }
})

test('3. Negative window ticket rejections: malformed, smuggled PR fields, expired, TTL/runtime exceeded, tampered, wrong pin, requestor self-activation, revoked & replay', async () => {
  const fx = await createSyntheticFixture()
  const port = 49111
  try {
    const writeAndExpectCode = (content, expectedCode) => {
      fs.writeFileSync(fx.ticketPath, typeof content === 'string' ? content : JSON.stringify(content), 'utf8')
      assert.throws(
        () => launcher.verifyAndConsumeWindowTicket({ ticketPath: fx.ticketPath, dbPath: fx.dbPath, expectedPort: port, syntheticMode: true }),
        { code: expectedCode }
      )
    }

    // Malformed JSON
    writeAndExpectCode('{not-json', 'WINDOW_MALFORMED')

    // Smuggled release authorization fields
    const smuggled = makeSignedTicket(fx, { targetPort: port })
    writeAndExpectCode({ ...smuggled, prNumber: 69, orderedPlan: [] }, 'WINDOW_SMUGGLED_RELEASE_FIELDS')

    // Expired ticket
    const now = Date.now()
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port, issuedAt: new Date(now - 600000).toISOString(), expiresAt: new Date(now - 1000).toISOString() }), 'WINDOW_EXPIRED')

    // TTL > 15 min
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port, issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 16 * 60000).toISOString() }), 'WINDOW_TTL_EXCEEDED')

    // maxRuntimeSec > 840
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 841 }), 'WINDOW_RUNTIME_EXCEEDED')

    // Tampered payload
    const valid = makeSignedTicket(fx, { targetPort: port })
    writeAndExpectCode({ ...valid, maxRuntimeSec: 30 }, 'WINDOW_SIGNATURE_INVALID')

    // Wrong / stale PR #68 pin rejected against PR #73 target
    assert.equal(launcher.PINNED_COMMIT_SHA, 'b0888649b222d474969bf567a8311ea16284f3de')
    assert.equal(launcher.PINNED_MANIFEST_SHA256, 'f112dc77102274cfff24860a16958ee4453b63e0f3b66ecdfe291402a388c6ce')
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port, codeCommitSha: '0'.repeat(40) }), 'WINDOW_PIN_MISMATCH')
    writeAndExpectCode(makeSignedTicket(fx, {
      targetPort: port,
      codeCommitSha: '1ef66ec64bf97523c0456a1264c0e51626180a46',
      manifestSha256: '077530f7890f510210eddc5b4f3fc1ea5733c18b7366bc1459fe63d006b85bd1',
    }), 'WINDOW_PIN_MISMATCH')

    // Requestor (geministeve) self-activation rejection (both honest role='requestor' and spoofed role='approver')
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port, credential: fx.reqCred, actor: 'geministeve', role: 'requestor' }), 'SELF_ACTIVATION_FORBIDDEN')
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port, credential: fx.reqCred, actor: 'geministeve', role: 'approver' }), 'SELF_ACTIVATION_FORBIDDEN')

    // Valid consumption followed by immediate replay rejection!
    const once = makeSignedTicket(fx, { targetPort: port })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(once), 'utf8')
    const consumed = launcher.verifyAndConsumeWindowTicket({ ticketPath: fx.ticketPath, dbPath: fx.dbPath, expectedPort: port, syntheticMode: true })
    assert.equal(consumed.windowId, once.windowId)
    assert.equal(fs.existsSync(fx.ticketPath), false, 'Consumed release-window.json must be deleted immediately')
    writeAndExpectCode(once, 'WINDOW_REPLAY')

    // Revoked approver identity rejection
    const { ReleaseIdentityStore } = await import(pathToFileURL(path.join(fx.codeRoot, 'scripts', 'release-identities.mjs')).href)
    const store = new ReleaseIdentityStore(fx.dbPath)
    try { store.revokeIdentity({ actor: 'rebelventures', reason: 'test_revoke', revokedBy: 'sergio-owner' }) } finally { store.close() }
    writeAndExpectCode(makeSignedTicket(fx, { targetPort: port }), 'WINDOW_IDENTITY_REVOKED')
  } finally {
    fx.cleanup()
  }
})

test('4. Valid activation + per-release authorization enforcement + TWO distinct PRs (#901, #903) + automatic Worker rollback (#905) + replay & audit receipts', async () => {
  const fx = await createSyntheticFixture()
  const mock = await startFullProviderMock({ cfDeployToken: fx.cfDeployToken, cfVerifierToken: fx.cfVerifierToken, labAuditToken: fx.labAuditToken })
  const port = await getFreeLoopbackPort()
  let child = null
  try {
    const ticket = makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 60 })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(ticket), 'utf8')

    const endpoints = {
      RELEASE_GITHUB_API_BASE: `${mock.baseUrl}/gh`,
      RELEASE_CLOUDFLARE_API_BASE: `${mock.baseUrl}/cf/client/v4`,
      RELEASE_WORKER_ORIGIN: mock.baseUrl,
      RELEASE_PAGES_ORIGIN: mock.baseUrl,
      RELEASE_LAB_BASE_URL: mock.baseUrl,
    }
    child = spawnLauncher(fx, { port, endpoints })
    const active = await waitForEvent(child, 'release_window_active')
    assert.equal(active.ok, true)
    assert.equal(active.windowId, ticket.windowId)
    assert.equal(fs.existsSync(fx.ticketPath), false, 'release-window.json must be deleted before enabled readiness')
    const origin = `http://127.0.0.1:${port}`

    // 4a. Window ticket NEVER substitutes for individual release authorization!
    const unauth = await signedPost(origin, '/v1/releases', fx.reqCred, {
      authorizationId: 'auth-nonexistent-1234',
      repo: 'rebelventures/rblvnt',
      prNumber: mock.pr1.prNumber,
      headSha: mock.pr1.headSha,
      baseSha: mock.pr1.baseSha,
      integrationSha: mock.pr1.integrationSha,
      baseBranch: 'main',
      targetEnv: 'rblvnt-pages',
      artifactDigest: `sha256:${'1'.repeat(64)}`,
      orderedPlan: [{ action: 'merge_pr', target: 'rebelventures/rblvnt' }],
      rollbackPlan: [{ action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: mock.pr1.baseSha }],
      attemptId: 'unauth-attempt-1',
    })
    assert.equal(unauth.status, 404)
    assert.equal(unauth.json.errorCode, 'AUTH_NOT_FOUND')

    const authorizePr = async ({ pr, baseBranch, targetEnv, rsVer, phases, orderedPlan, rollbackPlan, attemptId, digest }) => {
      const authBody = {
        repo: 'rebelventures/rblvnt',
        prNumber: pr.prNumber,
        headSha: pr.headSha,
        baseSha: pr.baseSha,
        integrationSha: pr.integrationSha,
        baseBranch,
        targetEnv,
        artifactDigest: digest,
        orderedPlan,
        rollbackPlan,
        ttlMinutes: 15,
      }
      const authRes = await signedPost(origin, '/v1/authorizations', fx.aprCred, authBody)
      assert.equal(authRes.status, 201, JSON.stringify(authRes.json))
      const nowMs = Date.now()
      for (const phase of phases) {
        const rv = await signedPost(origin, '/v1/ruleset-verifications', fx.aprCred, {
          repo: 'rebelventures/rblvnt',
          branch: baseBranch,
          prNumber: pr.prNumber,
          headSha: pr.headSha,
          baseSha: pr.baseSha,
          integrationSha: pr.integrationSha,
          attemptId,
          phase,
          enforced: true,
          bypassCount: 0,
          bypassActors: [],
          rulesetVersions: [rsVer],
          checkedAt: new Date(nowMs).toISOString(),
          expiresAt: new Date(nowMs + 5 * 60000).toISOString(),
          evidenceNonce: `ev-${randomBytes(10).toString('hex')}`,
        })
        assert.equal(rv.status, 201, JSON.stringify(rv.json))
      }
      return { authId: authRes.json.authorizationId, authBody }
    }

    // 4b. Release #1 (PR #901, Pages)
    const a1 = await authorizePr({
      pr: mock.pr1,
      baseBranch: 'main',
      targetEnv: 'rblvnt-pages',
      rsVer: mock.mainRsVer,
      phases: ['preflight', 'merge_pr'],
      orderedPlan: [{ action: 'merge_pr', target: 'rebelventures/rblvnt' }, { action: 'smoke_check', target: 'https://rblvnt.com/' }],
      rollbackPlan: [{ action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: mock.pr1.baseSha }],
      attemptId: 'dual-pr901-1',
      digest: `sha256:${'1'.repeat(64)}`,
    })
    const rel1 = await signedPost(origin, '/v1/releases', fx.reqCred, { authorizationId: a1.authId, ...a1.authBody, attemptId: 'dual-pr901-1' })
    assert.equal(rel1.status, 200, JSON.stringify(rel1.json))
    assert.equal(rel1.json.status, 'succeeded')
    assert.equal(rel1.json.mergeSha, mock.pr1.mergeSha)

    // Replay of Approval #1 fails closed (409 AUTH_REPLAY)
    const rep1 = await signedPost(origin, '/v1/releases', fx.reqCred, { authorizationId: a1.authId, ...a1.authBody, attemptId: 'dual-pr901-replay' })
    assert.equal(rep1.status, 409)
    assert.equal(rep1.json.errorCode, 'AUTH_REPLAY')

    // 4c. Release #2 (PR #903, separate independent Approval #2)
    const a2 = await authorizePr({
      pr: mock.pr2,
      baseBranch: 'main',
      targetEnv: 'rblvnt-pages',
      rsVer: mock.mainRsVer,
      phases: ['preflight', 'merge_pr'],
      orderedPlan: [{ action: 'merge_pr', target: 'rebelventures/rblvnt' }, { action: 'smoke_check', target: 'https://rblvnt.com/' }],
      rollbackPlan: [{ action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: mock.pr2.baseSha }],
      attemptId: 'dual-pr903-1',
      digest: `sha256:${'2'.repeat(64)}`,
    })
    const rel2 = await signedPost(origin, '/v1/releases', fx.reqCred, { authorizationId: a2.authId, ...a2.authBody, attemptId: 'dual-pr903-1' })
    assert.equal(rel2.status, 200, JSON.stringify(rel2.json))
    assert.equal(rel2.json.status, 'succeeded')
    assert.equal(rel2.json.mergeSha, mock.pr2.mergeSha)

    // 4d. Rollback verification (PR #905 Worker deploy -> post-deploy /healthz 500 -> automatic rollback to PREV_WORKER_VER!)
    const a3 = await authorizePr({
      pr: mock.pr3,
      baseBranch: 'rblvnt.agents',
      targetEnv: 'rblvnt-agents',
      rsVer: mock.workerRsVer,
      phases: ['preflight', 'deploy_worker'],
      orderedPlan: [{ action: 'deploy_worker', target: 'rblvnt-agents' }, { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' }],
      rollbackPlan: [{ action: 'rollback_worker', target: 'rblvnt-agents', previousVersionOrSha: mock.prevWorkerVer }],
      attemptId: 'dual-pr905-rb',
      digest: mock.workerArtifactDigest,
    })
    const rel3 = await signedPost(origin, '/v1/releases', fx.reqCred, { authorizationId: a3.authId, ...a3.authBody, attemptId: 'dual-pr905-rb' })
    assert.equal(rel3.status, 502, `Expected 502 with automatic rollback, got ${rel3.status}: ${JSON.stringify(rel3.json)}`)
    assert.equal(rel3.json.errorCode, 'MISSING_RECEIPT', JSON.stringify(rel3.json))
    assert.equal(rel3.json.rollback?.triggered, true)
    assert.equal(rel3.json.rollback?.ok, true)
    assert.equal(mock.state.activeWorkerVersion, mock.prevWorkerVer, 'Failed Worker smoke must automatically roll back to previous healthy version')
    assert.deepEqual(mock.state.workerDeployments, [mock.badWorkerVer, mock.prevWorkerVer])
    assert.equal(mock.state.merges.length, 2)
    assert.equal(mock.state.labPosts.length, 3, 'All 3 outcomes (2 releases + 1 rollback) must post Lab audit receipts')

    child.kill()
    await new Promise(resolve => child.once('exit', resolve))
    assert.equal((await launcher.checkPortClosed(port)).closed, true)

    // Replaying consumed window ticket fails closed!
    fs.writeFileSync(fx.ticketPath, JSON.stringify(ticket), 'utf8')
    assert.throws(
      () => launcher.verifyAndConsumeWindowTicket({ ticketPath: fx.ticketPath, dbPath: fx.dbPath, expectedPort: port, syntheticMode: true }),
      { code: 'WINDOW_REPLAY' }
    )
  } finally {
    try { if (child && child.exitCode === null) child.kill('SIGKILL') } catch {}
    await mock.close()
    fx.cleanup()
  }
})

test('5. Crash (SIGKILL) leaves zero orphaned process & restart returns to disabled; abandoned session auto-shuts down within bounded budget', async () => {
  const fx = await createSyntheticFixture()
  const port = await getFreeLoopbackPort()
  const dummyEndpoints = {
    RELEASE_GITHUB_API_BASE: 'http://127.0.0.1:49991/gh',
    RELEASE_CLOUDFLARE_API_BASE: 'http://127.0.0.1:49991/cf/client/v4',
    RELEASE_WORKER_ORIGIN: 'http://127.0.0.1:49991',
    RELEASE_PAGES_ORIGIN: 'http://127.0.0.1:49991',
    RELEASE_LAB_BASE_URL: 'http://127.0.0.1:49991',
  }
  let c1 = null
  let c2 = null
  let c3 = null
  try {
    // 5a. Start enabled window -> SIGKILL abruptly -> zero orphaned process -> restart is Disabled!
    fs.writeFileSync(fx.ticketPath, JSON.stringify(makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 60 })), 'utf8')
    c1 = spawnLauncher(fx, { port, endpoints: dummyEndpoints })
    await waitForEvent(c1, 'release_window_active')
    assert.equal(fs.existsSync(fx.ticketPath), false)

    c1.kill('SIGKILL')
    await new Promise(resolve => c1.once('exit', resolve))
    assert.equal((await launcher.checkPortClosed(port)).closed, true, 'In-process architecture must release port immediately on SIGKILL (zero orphaned child)')

    // Restart after crash MUST boot into Disabled mode!
    c2 = spawnLauncher(fx, { port, endpoints: dummyEndpoints })
    const disEv = await waitForEvent(c2, 'release_runner_listening')
    assert.equal(disEv.enabled, false, 'Restart after crash must default to disabled')
    const hz = await (await fetch(`http://127.0.0.1:${port}/healthz`)).json()
    assert.equal(hz.enabled, false)
    assert.equal(hz.status, 'DISPATCHER_DISABLED')
    c2.kill('SIGKILL')
    await new Promise(resolve => c2.once('exit', resolve))
    assert.equal((await launcher.checkPortClosed(port)).closed, true)

    // 5b. Abandoned Owner session (no stop signal): auto-shuts down cleanly at startup-inclusive maxRuntimeSec (4s)!
    const t0 = Date.now()
    fs.writeFileSync(fx.ticketPath, JSON.stringify(makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 4 })), 'utf8')
    c3 = spawnLauncher(fx, { port, endpoints: dummyEndpoints })
    const act3 = await waitForEvent(c3, 'release_window_active')
    assert.equal(act3.independentWatchdogArmed, true)
    assert.equal(Date.parse(act3.deadlineUtc) - Date.parse(act3.startedAtUtc), 4000, 'Budget must be anchored at processStartMs including startup')
    const exitCode = await new Promise((resolve, reject) => {
      const t = setTimeout(() => { try { c3.kill('SIGKILL') } catch {}; reject(new Error('Abandoned session timeout hung')) }, 12000)
      c3.once('exit', code => { clearTimeout(t); resolve(code) })
    })
    assert.equal(exitCode, 0)
    assert.ok(Date.now() - t0 <= 6000, `Abandoned session must exit within bounded budget (took ${Date.now() - t0}ms)`)
    assert.equal((await launcher.checkPortClosed(port)).closed, true)
    const rec = JSON.parse(fs.readFileSync(fx.receiptPath, 'utf8'))
    assert.equal(rec.ok, true)
    assert.equal(rec.stopReason, 'bounded_max_runtime_reached')
    assert.equal(rec.portClosed, true)
    assert.equal(rec.returnedToDisabledDefault, true)
  } finally {
    for (const c of [c1, c2, c3]) { try { if (c && c.exitCode === null) c.kill('SIGKILL') } catch {} }
    fx.cleanup()
  }
})

test('6. Fail-closed shutdown failure, port-still-open rejection & hung-shutdown hard abort watchdog', async () => {
  const fx = await createSyntheticFixture()
  const noopOut = { write: () => {} }
  try {
    // 6a. shutdown() throws -> receipt ok=false, SHUTDOWN_FAILED, exit code 1
    const t1 = makeSignedTicket(fx, { targetPort: 49201, maxRuntimeSec: 60 })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(t1), 'utf8')
    let exitCode1 = null
    const run1 = await launcher.runDualModeLauncher({
      codeRoot: fx.codeRoot,
      dataRoot: fx.dataRoot,
      dbPathArg: fx.dbPath,
      port: 49201,
      syntheticMode: true,
      portChecker: async () => ({ closed: true, detail: 'ECONNREFUSED' }),
      cliStarter: async () => ({ port: 49201, shutdown: async () => { throw new Error('simulated_shutdown_throw') } }),
      onExit: c => { exitCode1 = c },
      stdout: noopOut,
      stderr: noopOut,
    })
    const rec1 = await run1.stop('test_shutdown_error')
    assert.equal(rec1.ok, false)
    assert.equal(rec1.errorCode, 'SHUTDOWN_FAILED')
    assert.equal(exitCode1, 1)

    // 6b. Port remains open after shutdown() -> receipt ok=false, STOP_PORT_STILL_OPEN, exit code 1
    const t2 = makeSignedTicket(fx, { targetPort: 49202, maxRuntimeSec: 60 })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(t2), 'utf8')
    let calls = 0
    let exitCode2 = null
    const run2 = await launcher.runDualModeLauncher({
      codeRoot: fx.codeRoot,
      dataRoot: fx.dataRoot,
      dbPathArg: fx.dbPath,
      port: 49202,
      syntheticMode: true,
      portChecker: async () => (++calls === 1 ? { closed: true, detail: 'ECONNREFUSED' } : { closed: false, detail: 'connected_open' }),
      cliStarter: async () => ({ port: 49202, shutdown: async () => {} }),
      onExit: c => { exitCode2 = c },
      stdout: noopOut,
      stderr: noopOut,
    })
    const rec2 = await run2.stop('test_port_still_open')
    assert.equal(rec2.ok, false)
    assert.equal(rec2.errorCode, 'STOP_PORT_STILL_OPEN')
    assert.equal(exitCode2, 1)

    // 6c. Hung shutdown() (never resolves) -> Layer 2 hard abort watchdog exits 2 & writes SHUTDOWN_HUNG_ABORTED receipt!
    const t3 = makeSignedTicket(fx, { targetPort: 49203, maxRuntimeSec: 60 })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(t3), 'utf8')
    let exitCode3 = null
    const exitP3 = new Promise(resolve => {
      launcher.runDualModeLauncher({
        codeRoot: fx.codeRoot,
        dataRoot: fx.dataRoot,
        dbPathArg: fx.dbPath,
        port: 49203,
        syntheticMode: true,
        shutdownGraceMs: 250,
        portChecker: async () => ({ closed: true, detail: 'ECONNREFUSED' }),
        cliStarter: async () => ({ port: 49203, shutdown: () => new Promise(() => {}) }),
        onExit: c => { exitCode3 = c; resolve(c) },
        stdout: noopOut,
        stderr: noopOut,
      }).then(r => { r.stop('test_hung_shutdown') })
    })
    await exitP3
    assert.equal(exitCode3, 2)
    const abortRec = JSON.parse(fs.readFileSync(fx.receiptPath, 'utf8'))
    assert.equal(abortRec.ok, false)
    assert.equal(abortRec.errorCode, 'SHUTDOWN_HUNG_ABORTED')
  } finally {
    fx.cleanup()
  }
})

test('7. Concurrent activation rejection: same-ticket race & distinct-ticket PORT_IN_USE keep active runner healthy', async () => {
  const fx = await createSyntheticFixture()
  const port = await getFreeLoopbackPort()
  const dummyEndpoints = {
    RELEASE_GITHUB_API_BASE: 'http://127.0.0.1:49991/gh',
    RELEASE_CLOUDFLARE_API_BASE: 'http://127.0.0.1:49991/cf/client/v4',
    RELEASE_WORKER_ORIGIN: 'http://127.0.0.1:49991',
    RELEASE_PAGES_ORIGIN: 'http://127.0.0.1:49991',
    RELEASE_LAB_BASE_URL: 'http://127.0.0.1:49991',
  }
  let c1 = null
  let c2 = null
  try {
    // 7a. Same-ticket concurrent SQLite nonce burn (even if unlink hasn't happened yet) -> exactly 1 wins, 1 gets WINDOW_REPLAY
    const raceTicket = makeSignedTicket(fx, { targetPort: port })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(raceTicket), 'utf8')
    const first = launcher.verifyAndConsumeWindowTicket({ ticketPath: fx.ticketPath, dbPath: fx.dbPath, expectedPort: port, syntheticMode: true, unlinkFn: () => {} })
    assert.equal(first.windowId, raceTicket.windowId)
    assert.throws(
      () => launcher.verifyAndConsumeWindowTicket({ ticketPath: fx.ticketPath, dbPath: fx.dbPath, expectedPort: port, syntheticMode: true, unlinkFn: () => {} }),
      { code: 'WINDOW_REPLAY' }
    )
    fs.unlinkSync(fx.ticketPath)

    // 7b. Distinct valid ticket while Instance 1 is running -> Instance 2 fails PORT_IN_USE while Instance 1 stays healthy!
    fs.writeFileSync(fx.ticketPath, JSON.stringify(makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 60 })), 'utf8')
    c1 = spawnLauncher(fx, { port, endpoints: dummyEndpoints })
    await waitForEvent(c1, 'release_window_active')

    fs.writeFileSync(fx.ticketPath, JSON.stringify(makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 60 })), 'utf8')
    c2 = spawnLauncher(fx, { port, endpoints: dummyEndpoints })
    let err2 = ''
    c2.stderr.on('data', d => { err2 += d.toString('utf8') })
    const code2 = await new Promise(resolve => c2.once('exit', resolve))
    assert.notEqual(code2, 0)
    assert.match(err2, /PORT_IN_USE/)

    // Instance 1 still healthy
    const hz = await (await fetch(`http://127.0.0.1:${port}/healthz`)).json()
    assert.equal(hz.enabled, true)
    c1.kill('SIGKILL')
    await new Promise(resolve => c1.once('exit', resolve))
  } finally {
    for (const c of [c1, c2]) { try { if (c && c.exitCode === null) c.kill('SIGKILL') } catch {} }
    fx.cleanup()
  }
})

test('8. Security guards reject NODE_OPTIONS, tampered PR #68 script, admin/SYSTEM/wrong live account & non-8788 live port', async () => {
  const fx = await createSyntheticFixture()
  try {
    assert.throws(() => launcher.checkRuntimeAndScrubEnv({ env: { NODE_OPTIONS: '--require evil.js' }, syntheticMode: true }), { code: 'UNTRUSTED_RUNTIME_INJECTION' })
    assert.throws(() => launcher.assertRestrictedEnabledContext({ syntheticMode: false, identityProbe: () => ({ account: 'HOST\\admin', isAdmin: true, isSystem: false }) }), { code: 'PRIVILEGED_CONTEXT_PROHIBITED' })
    assert.throws(() => launcher.assertRestrictedEnabledContext({ syntheticMode: false, identityProbe: () => ({ account: 'NT AUTHORITY\\SYSTEM', isAdmin: true, isSystem: true }) }), { code: 'PRIVILEGED_CONTEXT_PROHIBITED' })
    assert.throws(() => launcher.assertRestrictedEnabledContext({ syntheticMode: false, identityProbe: () => ({ account: 'HOST\\other-user', isAdmin: false, isSystem: false }) }), { code: 'RESTRICTED_ACCOUNT_REQUIRED' })

    const non8788 = makeSignedTicket(fx, { targetPort: 49111 })
    fs.writeFileSync(fx.ticketPath, JSON.stringify(non8788), 'utf8')
    assert.throws(
      () => launcher.verifyAndConsumeWindowTicket({ ticketPath: fx.ticketPath, dbPath: fx.dbPath, expectedPort: 49111, syntheticMode: false }),
      { code: 'WINDOW_PORT_MISMATCH' }
    )

    fs.appendFileSync(path.join(fx.codeRoot, 'scripts', 'release-adapters.mjs'), '\n// tamper\n', 'utf8')
    assert.throws(() => launcher.verifyCodePins(fx.codeRoot), { code: 'CODE_PIN_MISMATCH' })
  } finally {
    fx.cleanup()
  }
})

test('9. Independent OS-thread watchdog terminates intentionally blocked main event loop (while(true){}) within bounded window & restart returns disabled', async () => {
  const fx = await createSyntheticFixture()
  const port = await getFreeLoopbackPort()
  const dummyEndpoints = {
    RELEASE_GITHUB_API_BASE: 'http://127.0.0.1:49991/gh',
    RELEASE_CLOUDFLARE_API_BASE: 'http://127.0.0.1:49991/cf/client/v4',
    RELEASE_WORKER_ORIGIN: 'http://127.0.0.1:49991',
    RELEASE_PAGES_ORIGIN: 'http://127.0.0.1:49991',
    RELEASE_LAB_BASE_URL: 'http://127.0.0.1:49991',
  }
  let blockedProc = null
  let restartProc = null
  try {
    fs.writeFileSync(fx.ticketPath, JSON.stringify(makeSignedTicket(fx, { targetPort: port, maxRuntimeSec: 3 })), 'utf8')
    const harnessScript = `
      const launcher = require(${JSON.stringify(LAUNCHER_PATH)});
      launcher.runDualModeLauncher({
        codeRoot: ${JSON.stringify(fx.codeRoot)},
        dataRoot: ${JSON.stringify(fx.dataRoot)},
        dbPathArg: ${JSON.stringify(fx.dbPath)},
        port: ${port},
        syntheticMode: true,
        endpointOverrides: ${JSON.stringify(dummyEndpoints)},
        processStartMs: Date.now(),
        mutateProcessEnv: true,
      }).then(() => {
        // Intentionally freeze main V8 event loop forever AFTER enabled window is active!
        setTimeout(() => { while (true) {} }, 150);
      });
    `
    const t0 = Date.now()
    blockedProc = spawn(process.execPath, ['-e', harnessScript], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    let stderrBuf = ''
    blockedProc.stderr.on('data', d => { stderrBuf += d.toString('utf8') })
    const active = await waitForEvent(blockedProc, 'release_window_active')
    assert.equal(active.independentWatchdogArmed, true)

    const exitCode = await new Promise((resolve, reject) => {
      const t = setTimeout(() => { try { blockedProc.kill('SIGKILL') } catch {}; reject(new Error('Independent watchdog failed to kill blocked event loop')) }, 10000)
      blockedProc.once('exit', code => { clearTimeout(t); resolve(code) })
    })
    const elapsedMs = Date.now() - t0
    assert.notEqual(exitCode, 0, 'Blocked event-loop abort must exit non-zero')
    assert.ok(elapsedMs <= 5500, `Independent watchdog took too long (${elapsedMs}ms)`)
    assert.match(stderrBuf, /INDEPENDENT_WATCHDOG_ABORT/)
    assert.equal((await launcher.checkPortClosed(port)).closed, true, 'Port must close immediately when independent watchdog kills process')

    const rec = JSON.parse(fs.readFileSync(fx.receiptPath, 'utf8'))
    assert.equal(rec.ok, false)
    assert.equal(rec.errorCode, 'INDEPENDENT_WATCHDOG_ABORT')
    assert.equal(rec.returnedToDisabledDefault, true)

    // Restart after watchdog abort MUST boot into Disabled mode!
    restartProc = spawnLauncher(fx, { port, endpoints: dummyEndpoints })
    const disEv = await waitForEvent(restartProc, 'release_runner_listening')
    assert.equal(disEv.enabled, false)
    restartProc.kill('SIGKILL')
    await new Promise(resolve => restartProc.once('exit', resolve))
  } finally {
    for (const c of [blockedProc, restartProc]) { try { if (c && c.exitCode === null) c.kill('SIGKILL') } catch {} }
    fx.cleanup()
  }
})

test('10. RUNBOOK.md install & Owner commands parse cleanly in PS 5.1, use repo-relative paths with zero private paths or real IDs, pin all artifact SHA-256s (incl. untouched PR #69 fallback), check $LASTEXITCODE, require both S4U drill params, and have zero suppressed cleanup errors', () => {
  const runbookText = fs.readFileSync(RUNBOOK_PATH, 'utf8')
  const installMatch = runbookText.match(/# INSTALL_BLOCK_START([\s\S]*?)# INSTALL_BLOCK_END/)
  const ownerMatch = runbookText.match(/# OWNER_WINDOW_BLOCK_START([\s\S]*?)# OWNER_WINDOW_BLOCK_END/)
  assert.ok(installMatch && ownerMatch, 'RUNBOOK.md must contain both INSTALL and OWNER_WINDOW blocks')

  const installBlock = installMatch[1]
  const ownerBlock = ownerMatch[1]

  // Zero private paths, placeholder paths, or scratch paths anywhere in RUNBOOK.md
  assert.doesNotMatch(runbookText, /C:\\Users\\|C:\\path\\to\\|\\brain\\|\\scratch\\|antigravity/i, 'RUNBOOK.md must contain zero private or placeholder paths')

  // Verify exact accepted PR #73 dual-mode launcher hash + untouched PR #69 disabled-only fallback + all pinned artifact hashes match disk
  const ACCEPTED_LAUNCHER_SHA = 'f37823af4a7919f281627dabf9099ff3ca5ac9936bc2649c7d68151998e2711c'
  const PR69_FALLBACK_SHA = 'ab80e36760c5ce0e53c7224f062c1e95d663e15c1a9284abfe0aa3ca71f55737'
  const launcherSha = createHash('sha256').update(fs.readFileSync(LAUNCHER_PATH)).digest('hex')
  assert.equal(launcherSha, ACCEPTED_LAUNCHER_SHA, 'Accepted dual-mode disabled.cjs SHA-256 must match PR #73 pin')
  const fallbackPath = path.join(PR69_DIR, 'disabled.cjs')
  const fallbackSha = createHash('sha256').update(fs.readFileSync(fallbackPath)).digest('hex')
  assert.equal(fallbackSha, PR69_FALLBACK_SHA, 'Original PR #69 disabled-only fallback must remain untouched')
  const dispatcherSha = createHash('sha256').update(fs.readFileSync(path.join(PINNED_PR68_SRC, 'release-dispatcher.mjs'))).digest('hex')
  const adaptersSha = createHash('sha256').update(fs.readFileSync(path.join(PINNED_PR68_SRC, 'release-adapters.mjs'))).digest('hex')
  const exampleCfgSha = createHash('sha256').update(fs.readFileSync(EXAMPLE_CFG_PATH)).digest('hex')
  const reconcilePath = path.join(PR69_DIR, 'Reconcile-NUKie-PR68.ps1')
  const verifyPath = path.join(PR69_DIR, 'Verify-NUKie-Disabled.ps1')
  const rollbackPath = path.join(PR69_DIR, 'Rollback-NUKie-PR68.ps1')
  const reconcileSha = createHash('sha256').update(fs.readFileSync(reconcilePath)).digest('hex')
  const verifySha = createHash('sha256').update(fs.readFileSync(verifyPath)).digest('hex')
  const rollbackSha = createHash('sha256').update(fs.readFileSync(rollbackPath)).digest('hex')

  for (const [label, relPath, hash] of [
    ['release-dispatcher.mjs', 'scripts\\release-dispatcher.mjs', dispatcherSha],
    ['release-adapters.mjs', 'scripts\\release-adapters.mjs', adaptersSha],
    ['disabled.cjs', 'scripts\\nukie-dual-mode-launcher\\disabled.cjs', launcherSha],
    ['provider-config.example.json', 'scripts\\nukie-dual-mode-launcher\\provider-config.example.json', exampleCfgSha],
    ['Reconcile-NUKie-PR68.ps1', 'scripts\\nukie-pr68-reconcile\\Reconcile-NUKie-PR68.ps1', reconcileSha],
    ['Verify-NUKie-Disabled.ps1', 'scripts\\nukie-pr68-reconcile\\Verify-NUKie-Disabled.ps1', verifySha],
  ]) {
    assert.ok(installBlock.includes(relPath), `Install command must include repo-relative path for ${label}`)
    assert.ok(installBlock.includes(hash), `Install command must pin exact SHA-256 for ${label}`)
  }
  assert.match(installBlock, /-SourceScriptsDir\s+\$scriptsSrc/, 'Install command must stage updated scripts via -SourceScriptsDir')
  assert.ok(runbookText.includes('scripts/nukie-pr68-reconcile/Rollback-NUKie-PR68.ps1') && runbookText.includes(rollbackSha), 'Runbook must pin Rollback-NUKie-PR68.ps1 repo path & SHA-256')
  assert.ok(runbookText.includes('scripts/nukie-pr68-reconcile/disabled.cjs') && runbookText.includes(fallbackSha), 'Runbook must pin untouched PR #69 fallback path & SHA-256')
  assert.ok(runbookText.includes('node --test tests/nukie-dual-mode-launcher/disabled.test.mjs'), 'Runbook must document clean-checkout test command')

  // Verify BOTH mandatory S4U drill parameters and explicit $LASTEXITCODE checks
  assert.match(installBlock, /-RunS4uDrill/)
  assert.match(installBlock, /-AuthorizeS4uDrill\s+'AUTHORIZED-DISABLED-S4U-DRILL'/)
  assert.equal((installBlock.match(/\$LASTEXITCODE\s+-ne\s+0/g) || []).length, 2, 'Must check $LASTEXITCODE after both Reconcile and Verify')
  const installCodeOnly = installBlock.replace(/^\s*#.*$/gm, '')
  assert.doesNotMatch(installCodeOnly, /\bicacls\b|Set-Acl/i, 'provider-config.json staging must preserve existing ACLs with zero ACL mutations')

  // Verify zero suppressed cleanup errors & independent activation + shutdown + cleanup checks in Owner command
  assert.doesNotMatch(ownerBlock, /SilentlyContinue/i, 'Owner cleanup must NEVER suppress errors with SilentlyContinue')
  assert.doesNotMatch(ownerBlock, /catch\s*\{\s*\}/, 'Owner cleanup must NEVER use empty catch blocks')
  assert.match(ownerBlock, /Settings\.Enabled\s+-ne\s+\$false/, 'Owner cleanup must independently verify Settings.Enabled -eq $false')
  assert.match(ownerBlock, /State\s+-ne\s+'Disabled'/, 'Owner cleanup must independently verify State -eq Disabled')
  assert.match(ownerBlock, /\/healthz/, 'Owner command must positively verify enabled /healthz')
  assert.match(ownerBlock, /shutdown-receipt\.json/, 'Owner command must positively verify shutdown-receipt.json')
  assert.match(ownerBlock, /Resolve-PrincipalSid/, 'Owner command must verify restricted runner SID')

  // Parse BOTH PowerShell blocks using real Windows PowerShell 5.1 Parser
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-runbook-parse-'))
  try {
    const f1 = path.join(tmpDir, 'install.ps1')
    const f2 = path.join(tmpDir, 'owner.ps1')
    fs.writeFileSync(f1, installBlock, 'utf8')
    fs.writeFileSync(f2, ownerBlock, 'utf8')
    const psCmd = `foreach ($f in @('${f1}','${f2}')) { $t=$null; $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$t,[ref]$e); if ($e.Count -gt 0) { throw ($e | Out-String) } }; Write-Output 'PS51_PARSE_OK'`
    const res = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psCmd], { encoding: 'utf8', windowsHide: true })
    assert.equal(res.status, 0, res.stderr || res.stdout)
    assert.match(res.stdout, /PS51_PARSE_OK/)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

function buildOwnerWindowHarness({ ownerBlock, ticketSrc, ticketDst, receiptPath, port, mode, windowId }) {
  const patched = ownerBlock
    .replace("C:\\ProgramData\\rblvnt-release-runner\\staging\\release-window.json", ticketSrc)
    .replace("C:\\ProgramData\\rblvnt-release-runner\\release-window.json", ticketDst)
    .replace("C:\\ProgramData\\rblvnt-release-runner\\shutdown-receipt.json", receiptPath)
    .replaceAll('8788', String(port))
    .replace('AddSeconds(20)', 'AddMilliseconds(4000)')
    .replace('Start-Sleep -Milliseconds 500', 'Start-Sleep -Milliseconds 40')
    .replace('AddMinutes(15)', 'AddMilliseconds(250)')
    .replace('Start-Sleep -Seconds 3', 'Start-Sleep -Milliseconds 40')
    .replace('function Resolve-PrincipalSid {', 'function Resolve-PrincipalSid_Original {')

  return `
$script:calls = New-Object System.Collections.ArrayList
$script:state = 'Disabled'
$script:enabled = $false
$script:polls = 0
$script:principalUserId = if ('${mode}' -eq 'wrong_identity') { 'S-1-5-21-9999-9999-9999-1001' } else { 'S-1-5-21-1111-2222-3333-1001' }
$script:principalLogon  = 'S4U'
$script:principalLevel  = 'Limited'

function Resolve-PrincipalSid {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Identity)
    if ($Identity -match 'rblvnt-runner$') { return 'S-1-5-21-1111-2222-3333-1001' }
    if ($Identity -match '^S-1-[0-9-]+$')   { return $Identity.ToUpperInvariant() }
    throw "Unresolvable mock identity: $Identity"
}
function Enable-ScheduledTask { param($TaskName) [void]$script:calls.Add('Enable'); $script:state='Ready'; $script:enabled=$true }
function Start-ScheduledTask  {
    param($TaskName)
    [void]$script:calls.Add('Start')
    if ('${mode}' -eq 'start_throws') { throw 'simulated Start-ScheduledTask COM failure' }
    if ('${mode}' -eq 'never_running') { $script:state = 'Ready'; return }
    $script:state = 'Running'
    if ('${mode}' -ne 'ticket_not_consumed' -and [System.IO.File]::Exists('${ticketDst}')) {
        Remove-Item -LiteralPath '${ticketDst}' -Force
    }
}
function Stop-ScheduledTask   {
    param($TaskName)
    [void]$script:calls.Add('Stop')
    if ('${mode}' -eq 'stop_throws') { throw 'simulated Stop-ScheduledTask COM error' }
    $script:state = 'Ready'
}
function Disable-ScheduledTask {
    param($TaskName)
    [void]$script:calls.Add('Disable')
    if ('${mode}' -eq 'settings_still_enabled') { $script:state = 'Disabled'; $script:enabled = $true; return }
    $script:state = 'Disabled'; $script:enabled = $false
}
function Get-ScheduledTask {
    param($TaskName)
    if ($script:calls.Contains('Start')) {
        $script:polls++
        if ('${mode}' -eq 'premature_exit' -and $script:polls -eq 2) {
            $script:state = 'Ready'
        } elseif (('${mode}' -eq 'clean' -or '${mode}' -eq 'settings_still_enabled' -or '${mode}' -eq 'open_port' -or '${mode}' -eq 'bad_receipt') -and $script:polls -eq 2 -and $script:state -eq 'Running') {
            $script:state = 'Ready'
            if ('${mode}' -eq 'bad_receipt') {
                '{"ok":true,"windowId":"wrong-window-id","portClosed":true,"returnedToDisabledDefault":true}' | Set-Content -LiteralPath '${receiptPath}' -Encoding UTF8
            } else {
                ('{"ok":true,"windowId":"${windowId}","portClosed":true,"returnedToDisabledDefault":true}') | Set-Content -LiteralPath '${receiptPath}' -Encoding UTF8
            }
        }
    }
    return [pscustomobject]@{
        TaskName  = $TaskName
        State     = $script:state
        Settings  = [pscustomobject]@{ Enabled = $script:enabled }
        Principal = [pscustomobject]@{ UserId = $script:principalUserId; LogonType = $script:principalLogon; RunLevel = $script:principalLevel }
    }
}
try {
${patched}
    Write-Output ('CALLS=' + ($script:calls -join ','))
    exit 0
} catch {
    Write-Output ('CALLS=' + ($script:calls -join ','))
    Write-Output ('CAUGHT=' + $_.Exception.Message)
    exit 1
}
`
}

function runPowerShellFileAsync(psFile) {
  return new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', psFile], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => { stdout += d.toString('utf8') })
    child.stderr.on('data', d => { stderr += d.toString('utf8') })
    child.once('error', reject)
    child.once('close', status => resolve({ status, stdout, stderr }))
  })
}

async function startMockHealthServer(handler) {
  let active = true
  const srv = http.createServer((req, res) => {
    if (!active) { res.destroy(); return }
    handler(req, res, () => {
      active = false
      srv.close()
    })
  })
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve))
  const port = srv.address().port
  return {
    port,
    close: () => new Promise(resolve => { try { srv.close(() => resolve()) } catch { resolve() } }),
  }
}

test('11. Fail-closed Owner cleanup executes ALL cleanup steps despite earlier errors and refuses green unless State=Disabled, Settings.Enabled=false, ticket absent & port closed', async () => {
  const runbookText = fs.readFileSync(RUNBOOK_PATH, 'utf8')
  const ownerBlock = runbookText.match(/# OWNER_WINDOW_BLOCK_START([\s\S]*?)# OWNER_WINDOW_BLOCK_END/)[1]
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-owner-cleanup-'))
  const healthyBody = JSON.stringify({
    ok: true,
    enabled: true,
    status: 'ready',
    durableState: true,
    codePin: { commitSha: launcher.PINNED_COMMIT_SHA, manifestSha256: launcher.PINNED_MANIFEST_SHA256 },
  })

  const runCleanupScenario = async ({ mode, keepPortOpen = false }) => {
    const windowId = `win-cleanup-${mode}`
    const ticketSrc = path.join(tmpDir, `src-${mode}.json`)
    const ticketDst = path.join(tmpDir, `dst-${mode}.json`)
    const receiptPath = path.join(tmpDir, `rec-${mode}.json`)
    fs.writeFileSync(ticketSrc, JSON.stringify({ windowId, role: 'approver' }), 'utf8')

    const mockSrv = await startMockHealthServer((req, res, closeSelf) => {
      if (!keepPortOpen) closeSelf()
      res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' })
      res.end(healthyBody)
    })
    try {
      const f = path.join(tmpDir, `run-${mode}.ps1`)
      fs.writeFileSync(f, buildOwnerWindowHarness({ ownerBlock, ticketSrc, ticketDst, receiptPath, port: mockSrv.port, mode, windowId }), 'utf8')
      return await runPowerShellFileAsync(f)
    } finally {
      await mockSrv.close()
    }
  }

  try {
    // 11a. Stop-ScheduledTask throws -> STILL calls Disable, removes ticket & verifies port; fails closed (exit 1, no confirmation!)
    const rStopErr = await runCleanupScenario({ mode: 'stop_throws' })
    assert.equal(rStopErr.status, 1)
    assert.doesNotMatch(rStopErr.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rStopErr.stdout, /CLEANUP_STATUS=FAIL/)
    assert.match(rStopErr.stdout, /CALLS=.*Stop.*Disable/, 'Disable must still be attempted after Stop failure')
    assert.match(rStopErr.stderr, /stop_task_failed/)

    // 11b. Settings.Enabled remains $true -> fails closed (exit 1, no confirmation!)
    const rSetEn = await runCleanupScenario({ mode: 'settings_still_enabled' })
    assert.equal(rSetEn.status, 1)
    assert.doesNotMatch(rSetEn.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rSetEn.stdout, /CLEANUP_STATUS=FAIL/)
    assert.match(rSetEn.stderr, /verify_task_settings_enabled_failed/)

    // 11c. Port remains open (real listening loopback socket!) -> fails closed (exit 1, no confirmation!)
    const rOpen = await runCleanupScenario({ mode: 'open_port', keepPortOpen: true })
    assert.equal(rOpen.status, 1)
    assert.doesNotMatch(rOpen.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rOpen.stdout, /CLEANUP_STATUS=FAIL/)
    assert.match(rOpen.stderr.replace(/\s+/g, ' '), /verify_port_closed_failed: 127\.0\.0\.1:\d+ accepted connection \(STILL OPEN\)/)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 150 })
  }
})

test('12. Owner procedure verifies activation independently of cleanup: rejects startup failure, premature exit, health-check failure & bad shutdown receipt even when cleanup passes; confirms healthy activation + clean shutdown', async () => {
  const runbookText = fs.readFileSync(RUNBOOK_PATH, 'utf8')
  const ownerBlock = runbookText.match(/# OWNER_WINDOW_BLOCK_START([\s\S]*?)# OWNER_WINDOW_BLOCK_END/)[1]
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-owner-activation-'))
  const healthyBody = JSON.stringify({
    ok: true,
    enabled: true,
    status: 'ready',
    durableState: true,
    codePin: { commitSha: launcher.PINNED_COMMIT_SHA, manifestSha256: launcher.PINNED_MANIFEST_SHA256 },
  })
  const disabledBody = JSON.stringify({
    ok: true,
    enabled: false,
    status: 'DISPATCHER_DISABLED',
    durableState: true,
    codePin: null,
  })

  const runActivationScenario = async ({ name, mode, healthMode = 'none' }) => {
    const windowId = `win-act-${name}`
    const ticketSrc = path.join(tmpDir, `src-${name}.json`)
    const ticketDst = path.join(tmpDir, `dst-${name}.json`)
    const receiptPath = path.join(tmpDir, `rec-${name}.json`)
    fs.writeFileSync(ticketSrc, JSON.stringify({ windowId, role: 'approver' }), 'utf8')

    let port
    let mockSrv = null
    if (healthMode === 'none') {
      port = await getFreeLoopbackPort()
    } else {
      mockSrv = await startMockHealthServer((req, res, closeSelf) => {
        if (healthMode === 'healthy_then_close') {
          closeSelf()
          res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' })
          res.end(healthyBody)
        } else if (healthMode === 'disabled_then_close') {
          closeSelf()
          res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' })
          res.end(disabledBody)
        } else if (healthMode === 'http500_then_close') {
          closeSelf()
          res.writeHead(500, { 'Content-Type': 'application/json', Connection: 'close' })
          res.end('{"ok":false}')
        }
      })
      port = mockSrv.port
    }
    try {
      const f = path.join(tmpDir, `run-${name}.ps1`)
      fs.writeFileSync(f, buildOwnerWindowHarness({ ownerBlock, ticketSrc, ticketDst, receiptPath, port, mode, windowId }), 'utf8')
      return await runPowerShellFileAsync(f)
    } finally {
      if (mockSrv) await mockSrv.close()
    }
  }

  try {
    // 12a. Startup failure (Start-ScheduledTask throws) + clean cleanup -> STILL fails closed (exit 1)!
    const rStartThrow = await runActivationScenario({ name: 'start-throws', mode: 'start_throws', healthMode: 'none' })
    assert.equal(rStartThrow.status, 1)
    assert.match(rStartThrow.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rStartThrow.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.doesNotMatch(rStartThrow.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rStartThrow.stderr.replace(/\s+/g, ' '), /RUN_ERROR:.*Start-ScheduledTask/)

    // 12b. Startup failure (task never enters Running) + clean cleanup -> STILL fails closed (exit 1)!
    const rNeverRun = await runActivationScenario({ name: 'never-running', mode: 'never_running', healthMode: 'none' })
    assert.equal(rNeverRun.status, 1)
    assert.match(rNeverRun.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rNeverRun.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.doesNotMatch(rNeverRun.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rNeverRun.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: task_never_observed_running/)

    // 12c. Identity mismatch (wrong runner SID) -> refuses BEFORE starting task; fails closed (exit 1)!
    const rWrongId = await runActivationScenario({ name: 'wrong-id', mode: 'wrong_identity', healthMode: 'none' })
    assert.equal(rWrongId.status, 1)
    assert.match(rWrongId.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rWrongId.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.doesNotMatch(rWrongId.stdout, /CALLS=.*Start/, 'Must NOT start task on identity mismatch')
    assert.match(rWrongId.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: identity_sid_mismatch/)

    // 12d. Premature process exit (exits before /healthz verified) + clean cleanup -> STILL fails closed (exit 1)!
    const rPremature = await runActivationScenario({ name: 'premature-exit', mode: 'premature_exit', healthMode: 'none' })
    assert.equal(rPremature.status, 1)
    assert.match(rPremature.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rPremature.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.doesNotMatch(rPremature.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rPremature.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: premature_task_exit/)

    // 12e. Health-check failure (/healthz returns enabled:false DISPATCHER_DISABLED) + clean cleanup -> STILL fails closed (exit 1)!
    const rHealthDis = await runActivationScenario({ name: 'health-disabled', mode: 'clean', healthMode: 'disabled_then_close' })
    assert.equal(rHealthDis.status, 1)
    assert.match(rHealthDis.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rHealthDis.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.doesNotMatch(rHealthDis.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rHealthDis.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: healthz_verification_failed:.*enabled=False/)

    // 12f. Health-check failure (/healthz returns HTTP 500) + clean cleanup -> STILL fails closed (exit 1)!
    const rHealth500 = await runActivationScenario({ name: 'health-500', mode: 'clean', healthMode: 'http500_then_close' })
    assert.equal(rHealth500.status, 1)
    assert.match(rHealth500.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rHealth500.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.doesNotMatch(rHealth500.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED/)
    assert.match(rHealth500.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: healthz_verification_failed/)

    // 12g. Ticket not consumed -> fails closed (exit 1) even when cleanup deletes ticket!
    const rNoConsume = await runActivationScenario({ name: 'no-consume', mode: 'ticket_not_consumed', healthMode: 'healthy_then_close' })
    assert.equal(rNoConsume.status, 1)
    assert.match(rNoConsume.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rNoConsume.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.match(rNoConsume.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: ticket_not_consumed/)

    // 12h. Healthy activation but mismatched shutdown-receipt windowId -> fails closed (exit 1)!
    const rBadRec = await runActivationScenario({ name: 'bad-receipt', mode: 'bad_receipt', healthMode: 'healthy_then_close' })
    assert.equal(rBadRec.status, 1)
    assert.match(rBadRec.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rBadRec.stdout, /ACTIVATION_STATUS=FAIL/)
    assert.match(rBadRec.stderr.replace(/\s+/g, ' '), /ACTIVATION_FAILURE: shutdown_receipt_invalid/)

    // 12i. Successful activation (identity + Running + ticket consumed + enabled /healthz) + clean shutdown receipt + verified cleanup -> PASS (exit 0)!
    const rSuccess = await runActivationScenario({ name: 'success', mode: 'clean', healthMode: 'healthy_then_close' })
    assert.equal(rSuccess.status, 0, rSuccess.stderr + rSuccess.stdout)
    assert.match(rSuccess.stdout, /RELEASE_WINDOW_ACTIVATED_CONFIRMED windowId=win-act-success/)
    assert.match(rSuccess.stdout, /CLEANUP_STATUS=PASS/)
    assert.match(rSuccess.stdout, /ACTIVATION_STATUS=PASS/)
    assert.match(rSuccess.stdout, /WINDOW_ACTIVATED_AND_CLOSED_CONFIRMED windowId=win-act-success/)
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 150 })
  }
})

test('13. Blank provider-config.example.json has empty schema keys only, fails closed as-is, passes disabled.cjs + PR #68 CLI validation with synthetic IDs, and stages atomically preserving ACLs in PS 5.1', async () => {
  const fx = await createSyntheticFixture()
  const rawCfg = JSON.parse(fs.readFileSync(EXAMPLE_CFG_PATH, 'utf8'))

  try {
    // 13a. Verify blank example schema (all 7 required keys empty; zero real IDs or secrets)
    assert.deepEqual(Object.keys(rawCfg).sort(), [
      'cloudflareAccountId',
      'cloudflareWorkerEditorPermissionGroupId',
      'cloudflareWorkerResourceKey',
      'githubAppId',
      'githubInstallationId',
      'githubReaderAppId',
      'githubReaderInstallationId',
    ])
    for (const [k, v] of Object.entries(rawCfg)) {
      assert.equal(v, '', `provider-config.example.json field "${k}" must be blank`)
    }

    // 13b. Blank example config fails closed in disabled.cjs validateProviderConfig()
    assert.throws(
      () => launcher.validateProviderConfig({ codeRoot: fx.codeRoot, dataRoot: fx.dataRoot, providerConfigPath: EXAMPLE_CFG_PATH }),
      { code: 'PROVIDER_CONFIG_MISSING' }
    )

    // 13c. Populated with synthetic IDs -> passes BOTH disabled.cjs AND PR #68 parseEnabledProviderConfig()
    const syntheticCfg = {
      githubAppId: '900001',
      githubInstallationId: '900011',
      githubReaderAppId: '900002',
      githubReaderInstallationId: '900012',
      cloudflareAccountId: '00000000000000000000000000000001',
      cloudflareWorkerEditorPermissionGroupId: '22222222222222222222222222222222',
      cloudflareWorkerResourceKey: 'com.cloudflare.edge.worker.script.rblvnt-agents',
    }
    const populatedPath = path.join(fx.codeRoot, 'provider-config.json')
    fs.writeFileSync(populatedPath, JSON.stringify(syntheticCfg, null, 2), 'utf8')
    const validated = launcher.validateProviderConfig({ codeRoot: fx.codeRoot, dataRoot: fx.dataRoot, providerConfigPath: populatedPath })
    assert.equal(validated.meta.githubAppId, '900001')
    assert.equal(validated.meta.githubInstallationId, '900011')
    assert.equal(validated.meta.githubReaderAppId, '900002')
    assert.equal(validated.meta.githubReaderInstallationId, '900012')
    assert.equal(validated.meta.cloudflareWorkerEditorPermissionGroupId, '22222222222222222222222222222222')
    assert.equal(validated.meta.cloudflareWorkerResourceKey, 'com.cloudflare.edge.worker.script.rblvnt-agents')

    const cliMod = await import(pathToFileURL(path.join(PINNED_PR68_SRC, 'release-runner-cli.mjs')).href)
    const cliCfg = cliMod.parseEnabledProviderConfig({
      RELEASE_GITHUB_APP_ID: validated.meta.githubAppId,
      RELEASE_GITHUB_INSTALLATION_ID: validated.meta.githubInstallationId,
      RELEASE_GITHUB_PRIVATE_KEY_FILE: validated.paths.githubRunnerKeyFile,
      RELEASE_GITHUB_READER_APP_ID: validated.meta.githubReaderAppId,
      RELEASE_GITHUB_READER_INSTALLATION_ID: validated.meta.githubReaderInstallationId,
      RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: validated.paths.githubReaderKeyFile,
      RELEASE_CLOUDFLARE_ACCOUNT_ID: validated.meta.cloudflareAccountId,
      RELEASE_CLOUDFLARE_TOKEN_ID: validated.meta.cloudflareTokenId,
      RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID: validated.meta.cloudflareWorkerEditorPermissionGroupId,
      RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: validated.meta.cloudflareWorkerResourceKey,
      RELEASE_CLOUDFLARE_API_TOKEN_FILE: validated.paths.cfDeployTokenFile,
      RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN_FILE: validated.paths.cfPolicyVerifierTokenFile,
      RELEASE_LAB_AUDIT_TOKEN_FILE: validated.paths.labAuditTokenFile,
    })
    assert.equal(cliCfg.cloudflareWorkerEditorPermissionGroupId, '22222222222222222222222222222222')
    assert.equal(cliCfg.cloudflareWorkerResourceKey, 'com.cloudflare.edge.worker.script.rblvnt-agents')

    // 13d. Execute exact Step 1 provider-config.json staging snippet from RUNBOOK.md in PS 5.1 StrictMode (fresh + replace + negative ACL/input)
    const runbookText = fs.readFileSync(RUNBOOK_PATH, 'utf8')
    const installBlock = runbookText.match(/# INSTALL_BLOCK_START([\s\S]*?)# INSTALL_BLOCK_END/)[1]
    const step1 = installBlock.match(/# Step 1:[\s\S]*?(?=\$approvedLauncherSha)/)[0]
    const stageDir = path.join(fx.root, 'stage-opt')
    fs.mkdirSync(stageDir, { recursive: true })
    const runStageTest = ({ cfgObj, aclMode = 'valid', tag }) => {
      const localCfg = path.join(fx.root, `local-cfg-${tag}.json`)
      fs.writeFileSync(localCfg, JSON.stringify(cfgObj, null, 2), 'utf8')
      const patchedStep1 = step1
        .replace("$codeRoot     = 'C:\\opt\\rblvnt-release-runner'", `$codeRoot = '${stageDir}'`)
        .replace(
          `$runnerSid = (New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME\\rblvnt-runner")).Translate([System.Security.Principal.SecurityIdentifier]).Value.ToUpperInvariant()`,
          `$runnerSid = 'S-1-5-21-1111-2222-3333-1001'`
        )
      const psScript = `
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exampleCfg = '${EXAMPLE_CFG_PATH}'
function Read-Host { param($Prompt) return '${localCfg}' }
function Get-Acl {
    param([string]$LiteralPath)
    if ($LiteralPath -eq '${stageDir}') {
        return [pscustomobject]@{ AreAccessRulesProtected = (${aclMode === 'unprotected_root' ? '$false' : '$true'}) }
    }
    $mkId = { param($sidStr)
        $o = New-Object psobject -Property @{ Value = $sidStr }
        $o | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) return [pscustomobject]@{ Value = $this.Value } }
        return $o
    }
    $aces = @(
        [pscustomobject]@{ IdentityReference = (& $mkId 'S-1-5-32-544'); AccessControlType = [Security.AccessControl.AccessControlType]::Allow; FileSystemRights = [Security.AccessControl.FileSystemRights]::FullControl },
        [pscustomobject]@{ IdentityReference = (& $mkId 'S-1-5-18');     AccessControlType = [Security.AccessControl.AccessControlType]::Allow; FileSystemRights = [Security.AccessControl.FileSystemRights]::FullControl },
        [pscustomobject]@{ IdentityReference = (& $mkId 'S-1-5-21-1111-2222-3333-1001'); AccessControlType = [Security.AccessControl.AccessControlType]::Allow; FileSystemRights = ${aclMode === 'runner_write' ? '[Security.AccessControl.FileSystemRights]::Modify' : '[Security.AccessControl.FileSystemRights]::ReadAndExecute'} }
    )
    return [pscustomobject]@{ Access = $aces }
}
${patchedStep1}
Write-Output 'STAGE_OK'
`
      const f = path.join(fx.root, `stage-${tag}.ps1`)
      fs.writeFileSync(f, psScript, 'utf8')
      return spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', f], { encoding: 'utf8', windowsHide: true })
    }

    // Fresh staging (File.Move)
    const rFresh = runStageTest({ cfgObj: syntheticCfg, tag: 'fresh' })
    assert.equal(rFresh.status, 0, rFresh.stderr + rFresh.stdout)
    assert.match(rFresh.stdout, /STAGE_OK/)
    const stagedObj = JSON.parse(fs.readFileSync(path.join(stageDir, 'provider-config.json'), 'utf8'))
    assert.deepEqual(stagedObj, syntheticCfg)

    // Repeat staging (File.Replace with [NullString]::Value)
    const rRepeat = runStageTest({ cfgObj: syntheticCfg, tag: 'repeat' })
    assert.equal(rRepeat.status, 0, rRepeat.stderr + rRepeat.stdout)

    // Negative: blank example rejected
    const rBlank = runStageTest({ cfgObj: rawCfg, tag: 'blank' })
    assert.notEqual(rBlank.status, 0)
    assert.match(rBlank.stderr.replace(/\s+/g, ' '), /Invalid numeric GitHub App/)

    // Negative: invalid account ID rejected
    const rBadId = runStageTest({ cfgObj: { ...syntheticCfg, cloudflareAccountId: 'not-a-valid-32hex-id' }, tag: 'badid' })
    assert.notEqual(rBadId.status, 0)
    assert.match(rBadId.stderr.replace(/\s+/g, ' '), /Invalid cloudflareAccountId/)

    // Negative: runner Write/Modify ACL rejected
    const rRunnerWrite = runStageTest({ cfgObj: syntheticCfg, aclMode: 'runner_write', tag: 'rwrite' })
    assert.notEqual(rRunnerWrite.status, 0)
    assert.match(rRunnerWrite.stderr.replace(/\s+/g, ' '), /prohibited mutation rights/)

    // Negative: unprotected parent root rejected
    const rUnprot = runStageTest({ cfgObj: syntheticCfg, aclMode: 'unprotected_root', tag: 'unprot' })
    assert.notEqual(rUnprot.status, 0)
    assert.match(rUnprot.stderr.replace(/\s+/g, ' '), /ACL inheritance is not protected/)
  } finally {
    fx.cleanup()
  }
})

test('14. Production port 127.0.0.1:8788 remains closed after all synthetic tests', async () => {
  const res = await launcher.checkPortClosed(8788)
  assert.equal(res.closed, true, `Expected 8788 closed after tests, got ${res.detail}`)
})

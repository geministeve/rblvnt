import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import {
  GitHubReaderTokenProvider,
  REQUIRED_GH_READER_PERMISSIONS,
  DEFAULT_READER_REFRESH_LEAD_MS,
} from './release-credentials.mjs'
import {
  GitHubReleaseAdapter,
  computeWorkerBundleDigest,
} from './release-adapters.mjs'
import {
  computeTrustedCodeManifest,
} from './release-runner.mjs'
import {
  ReleaseIdentityStore,
  signRequestEnvelope,
} from './release-identities.mjs'
import {
  RULESET_MAIN_SPEC,
  RULESET_WORKER_SPEC,
} from './release-bootstrap-specs.mjs'
import { startReleaseRunnerCli } from './release-runner-cli.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')

const RUNNER_APP_ID = '6434820'
const RUNNER_INSTALL_ID = '198588985'
const READER_APP_ID = '6434857'
const READER_INSTALL_ID = '198590164'

const HEAD_SHA = 'a1'.repeat(20)
const BASE_SHA = 'c3'.repeat(20)
const INTEGRATION_SHA = 'e5'.repeat(20)
const MERGE_SHA = 'f6'.repeat(20)
const PREV_WORKER_SHA = '45'.repeat(20)
const PINNED_RUNNER_COMMIT = '0c4735d73cabc6c25e370b589821b02967609637'
const PREV_WORKER_VERSION = 'abdf7df5-2eba-417b-8e7c-e85ae948d91a'
const NEW_WORKER_VERSION = 'dd44ee55-ff66-44aa-88bb-112233445566'
const PINNED_CF_ACCOUNT_ID = 'acct-561-test-001'
const PINNED_CF_TOKEN_ID = 'cf-tok-561-deploy-001'
const FIXTURE_CF_WORKER_EDITOR_GROUP_ID = '11223344556677889900aabbccddeeff'
const FIXTURE_CF_WORKER_RESOURCE_KEY = 'com.cloudflare.edge.worker.script.rblvnt-agents'
const TEST_CF_DEPLOY_TOKEN = 'cf-561-deploy-token-0123456789abcdef'
const TEST_CF_POLICY_VERIFIER_TOKEN = 'cf-561-ro-policy-verifier-9876543210fedcba'
const TEST_LAB_AUDIT_TOKEN = 'lab-561-audit-token-0123456789abcdef'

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

// Ephemeral distinct RSA keypairs generated strictly at test runtime — zero committed keys.
const { privateKey: RUNNER_KEY_PEM } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})
const { privateKey: READER_KEY_PEM } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
})

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-561-'))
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

function writeTestKeyFiles(dir) {
  fs.mkdirSync(dir, { recursive: true })
  const runnerKeyFile = path.join(dir, 'runner-6434820.pem')
  const readerKeyFile = path.join(dir, 'reader-6434857.pem')
  fs.writeFileSync(runnerKeyFile, RUNNER_KEY_PEM, { mode: 0o600 })
  fs.writeFileSync(readerKeyFile, READER_KEY_PEM, { mode: 0o600 })
  return { runnerKeyFile, readerKeyFile }
}

/**
 * Simulated-clock loopback mock for GitHub Runner App 6434820 (198588985),
 * GitHub Reader App 6434857 (198590164), Cloudflare, Worker, Pages, and Lab.
 */
async function startSimulatedClockMock(getClockMs, overrides = {}) {
  const startMs = getClockMs()
  const baseCommitIso = new Date(startMs - 10 * 60 * 1000).toISOString()
  const integCommitIso = new Date(startMs - 8 * 60 * 1000).toISOString()
  const wfRunIso = new Date(startMs - 5 * 60 * 1000).toISOString()
  const cfTokenExpiryIso = new Date(startMs + 30 * 24 * 60 * 60 * 1000).toISOString()

  const state = {
    runnerInstallation: {
      id: Number(RUNNER_INSTALL_ID),
      app_id: Number(RUNNER_APP_ID),
      account: { login: 'rebelventures' },
      suspended_at: null,
      repository_selection: 'selected',
      permissions: { contents: 'write', pull_requests: 'write', checks: 'read', metadata: 'read' },
    },
    readerInstallation: {
      id: Number(READER_INSTALL_ID),
      app_id: Number(READER_APP_ID),
      account: { login: 'rebelventures' },
      suspended_at: null,
      repository_selection: 'selected',
      permissions: { ...REQUIRED_GH_READER_PERMISSIONS },
    },
    readerInstallHttpStatus: 200,
    readerMintHttpStatus: 201,
    readerRevokeHttpStatus: 204,
    readerRevokeStatusQueue: [],
    readerMintDelayMs: 0,
    readerTokenTtlMs: 60 * 60 * 1000, // 60 minutes (standard GitHub App installation token lifetime)
    readerMintPermissionsOverride: null,
    readerMintRepoSelectionOverride: null,
    readerMintReposOverride: null,
    force401Tokens: new Set(),
    activeTokens: new Map(), // token -> { kind, expiresAtMs, revoked }
    readerInstallChecks: 0,
    runnerInstallChecks: 0,
    readerMintedTokens: [],
    runnerMintedTokens: [],
    readerRevokeAttempts: [],
    readerRevokedTokens: [],
    runnerRevokedTokens: [],
    readAuthHeadersSeen: [],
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
    branchHeads: { main: BASE_SHA, 'rblvnt.agents': BASE_SHA },
    reviews: [{ user: { login: 'rebelventures' }, state: 'APPROVED', commit_id: HEAD_SHA }],
    rulesetDetails: {
      '30636137': { ...RULESET_MAIN_SPEC, id: 30636137, updated_at: baseCommitIso },
      '30636166': { ...RULESET_WORKER_SPEC, id: 30636166, updated_at: baseCommitIso },
    },
    activeWorkerVersion: PREV_WORKER_VERSION,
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
  }

  const repoFiles = {
    'rblvnt.agents/wrangler.jsonc': SAMPLE_WRANGLER_SAFE,
    'rblvnt.agents/worker.js': SAMPLE_MODULES_SAFE['worker.js'],
    'rblvnt.agents/lab-research-registry.js': SAMPLE_MODULES_SAFE['lab-research-registry.js'],
    'rblvnt.agents/lab-queue.js': SAMPLE_MODULES_SAFE['lab-queue.js'],
  }

  const checkReadAuth = req => {
    const auth = String(req.headers.authorization || '')
    state.readAuthHeadersSeen.push(auth)
    if (!auth.startsWith('Bearer ')) return { ok: false, status: 401 }
    const tok = auth.slice(7).trim()
    const meta = state.activeTokens.get(tok)
    if (!meta || meta.kind !== 'reader' || meta.revoked || state.force401Tokens.has(tok) || meta.expiresAtMs <= getClockMs()) {
      return { ok: false, status: 401 }
    }
    return { ok: true, token: tok }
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

    // --- GitHub App Installation & Token Mint/Revoke Routes ---
    if (m === 'GET' && p === `/gh/app/installations/${READER_INSTALL_ID}`) {
      state.readerInstallChecks += 1
      if (state.readerInstallHttpStatus !== 200) {
        return send(state.readerInstallHttpStatus, { message: 'Reader installation error' })
      }
      return send(200, state.readerInstallation)
    }
    if (m === 'GET' && p === `/gh/app/installations/${RUNNER_INSTALL_ID}`) {
      state.runnerInstallChecks += 1
      return send(200, state.runnerInstallation)
    }
    if (m === 'POST' && p === `/gh/app/installations/${READER_INSTALL_ID}/access_tokens`) {
      if (state.readerMintDelayMs > 0) {
        await new Promise(r => setTimeout(r, state.readerMintDelayMs))
      }
      if (state.readerMintHttpStatus !== 201) {
        return send(state.readerMintHttpStatus, { message: 'Reader mint error' })
      }
      const tok = `ghs_rdr_${state.readerMintedTokens.length + 1}_${randomUUID().replace(/-/g, '')}`
      const expiresAtMs = getClockMs() + state.readerTokenTtlMs
      state.readerMintedTokens.push(tok)
      state.activeTokens.set(tok, { kind: 'reader', expiresAtMs, revoked: false })
      return send(201, {
        token: tok,
        expires_at: new Date(expiresAtMs).toISOString(),
        repository_selection: state.readerMintRepoSelectionOverride ?? 'selected',
        repositories: state.readerMintReposOverride ?? [{ full_name: 'rebelventures/rblvnt' }],
        permissions: state.readerMintPermissionsOverride ?? { ...REQUIRED_GH_READER_PERMISSIONS },
      })
    }
    if (m === 'POST' && p === `/gh/app/installations/${RUNNER_INSTALL_ID}/access_tokens`) {
      const tok = `ghs_mrg_${state.runnerMintedTokens.length + 1}_${randomUUID().replace(/-/g, '')}`
      const expiresAtMs = getClockMs() + 55 * 60 * 1000
      state.runnerMintedTokens.push(tok)
      state.activeTokens.set(tok, { kind: 'runner', expiresAtMs, revoked: false })
      return send(201, {
        token: tok,
        expires_at: new Date(expiresAtMs).toISOString(),
        repository_selection: 'selected',
        repositories: [{ full_name: 'rebelventures/rblvnt' }],
        permissions: { contents: 'write', pull_requests: 'write', checks: 'read', metadata: 'read' },
      })
    }
    if (m === 'DELETE' && p === '/gh/installation/token') {
      const auth = String(req.headers.authorization || '')
      const tok = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
      if (tok.startsWith('ghs_rdr_')) {
        state.readerRevokeAttempts.push(tok)
        const nextStatus = state.readerRevokeStatusQueue.length > 0
          ? state.readerRevokeStatusQueue.shift()
          : state.readerRevokeHttpStatus
        if (nextStatus !== 204 && !(nextStatus >= 200 && nextStatus < 300)) {
          return send(nextStatus, { message: `Revocation failed (${nextStatus}) for ${tok}` })
        }
        const meta = state.activeTokens.get(tok)
        if (meta) meta.revoked = true
        state.readerRevokedTokens.push(tok)
        return send(204, '')
      }
      const meta = state.activeTokens.get(tok)
      if (meta) meta.revoked = true
      if (tok.startsWith('ghs_mrg_')) state.runnerRevokedTokens.push(tok)
      return send(204, '')
    }

    // --- GitHub Read Routes (strictly require valid unexpired non-revoked Reader token!) ---
    if (m === 'GET' && p.startsWith('/gh/repos/rebelventures/rblvnt/')) {
      const authCheck = checkReadAuth(req)
      if (!authCheck.ok) return send(401, { message: 'Bad credentials' })

      if (p === '/gh/repos/rebelventures/rblvnt/pulls/48') return send(200, state.pr)
      if (p.startsWith('/gh/repos/rebelventures/rblvnt/git/ref/heads/')) {
        const br = decodeURIComponent(p.slice('/gh/repos/rebelventures/rblvnt/git/ref/heads/'.length))
        return state.branchHeads[br] ? send(200, { object: { sha: state.branchHeads[br] } }) : send(404, { message: 'Not Found' })
      }
      if (p === '/gh/repos/rebelventures/rblvnt/pulls/48/reviews') return send(200, state.reviews)
      if (p === '/gh/repos/rebelventures/rblvnt/rulesets') {
        return send(200, Object.values(state.rulesetDetails).map(rs => ({
          id: rs.id, name: rs.name, target: rs.target, enforcement: rs.enforcement,
        })))
      }
      if (p.match(/^\/gh\/repos\/rebelventures\/rblvnt\/rulesets\/\d+$/)) {
        const id = p.split('/').pop()
        return state.rulesetDetails[id] ? send(200, state.rulesetDetails[id]) : send(404, { message: 'Not Found' })
      }
      if (p === `/gh/repos/rebelventures/rblvnt/commits/${HEAD_SHA}/check-runs`) {
        return send(200, {
          check_runs: [{
            id: 7001, name: 'main-tests', status: 'completed', conclusion: 'success', head_sha: HEAD_SHA,
            app: { slug: 'github-actions' }, details_url: 'https://github.com/rebelventures/rblvnt/actions/runs/52330001/job/7001',
          }],
        })
      }
      if (p === '/gh/repos/rebelventures/rblvnt/actions/runs/52330001') {
        return send(200, {
          id: 52330001, repository: { full_name: 'rebelventures/rblvnt' }, path: '.github/workflows/test.yml',
          event: 'pull_request', status: 'completed', conclusion: 'success', head_sha: HEAD_SHA,
          created_at: wfRunIso, run_started_at: wfRunIso, pull_requests: [],
        })
      }
      if (p.startsWith('/gh/repos/rebelventures/rblvnt/git/commits/')) {
        const sha = p.split('/').pop()
        return commits[sha] ? send(200, commits[sha]) : send(404, { message: 'Not Found' })
      }
      if (p.startsWith('/gh/repos/rebelventures/rblvnt/contents/')) {
        const relPath = decodeURIComponent(p.slice('/gh/repos/rebelventures/rblvnt/contents/'.length))
        const content = repoFiles[relPath]
        return typeof content === 'string'
          ? send(200, { encoding: 'base64', content: Buffer.from(content, 'utf8').toString('base64') })
          : send(404, { message: 'Not Found' })
      }
      if (p === '/gh/repos/rebelventures/rblvnt/deployments') {
        return send(200, [{ id: 901, sha: MERGE_SHA, environment: 'github-pages' }])
      }
      if (p === '/gh/repos/rebelventures/rblvnt/deployments/901/statuses') {
        return send(200, [{ state: 'success' }])
      }
    }

    // --- GitHub Merge Write Route (strictly Runner token!) ---
    if (m === 'PUT' && p === '/gh/repos/rebelventures/rblvnt/pulls/48/merge') {
      const auth = String(req.headers.authorization || '')
      const tok = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
      const meta = state.activeTokens.get(tok)
      if (!meta || meta.kind !== 'runner' || meta.revoked) return send(403, { message: 'Runner token required' })
      state.pr = { ...state.pr, state: 'closed', merged: true, merge_commit_sha: MERGE_SHA }
      state.branchHeads.main = MERGE_SHA
      return send(200, { merged: true, sha: MERGE_SHA })
    }

    // --- Cloudflare / Worker / Pages / Lab Mock Routes ---
    if (m === 'GET' && p === '/cf/user/tokens/verify') {
      return send(401, { success: false, errors: [{ code: 1000, message: 'Account-owned tokens must use /accounts/{id}/tokens/verify' }] })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens/verify`) {
      return send(200, { success: true, result: { id: PINNED_CF_TOKEN_ID, status: 'active', expires_on: cfTokenExpiryIso } })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/tokens/permission_groups`) {
      if (req.headers.authorization !== `Bearer ${TEST_CF_POLICY_VERIFIER_TOKEN}`) return send(403, { success: false })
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
      if (req.headers.authorization !== `Bearer ${TEST_CF_POLICY_VERIFIER_TOKEN}`) return send(403, { success: false })
      return send(200, {
        success: true,
        result: {
          id: PINNED_CF_TOKEN_ID, status: 'active', expires_on: cfTokenExpiryIso,
          policies: [{
            effect: 'allow',
            resources: {
              [`com.cloudflare.api.account.${PINNED_CF_ACCOUNT_ID}`]: {
                [FIXTURE_CF_WORKER_RESOURCE_KEY]: '*',
              },
            },
            permission_groups: [{ id: FIXTURE_CF_WORKER_EDITOR_GROUP_ID, name: 'Individual Workers Editor' }],
          }],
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
      return send(403, { success: false })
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
      return send(200, { success: true, result: { id: NEW_WORKER_VERSION } })
    }
    if (m === 'GET' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/deployments`) {
      return send(200, {
        success: true,
        result: { deployments: [{ id: 'dep-live', versions: [{ version_id: state.activeWorkerVersion, percentage: 100 }] }] },
      })
    }
    if (m === 'POST' && p === `/cf/accounts/${PINNED_CF_ACCOUNT_ID}/workers/scripts/rblvnt-agents/deployments`) {
      const body = JSON.parse(raw || '{}')
      state.activeWorkerVersion = body.versions?.[0]?.version_id || state.activeWorkerVersion
      return send(200, { success: true, result: { id: 'dep-new', versions: [{ version_id: state.activeWorkerVersion, percentage: 100 }] } })
    }
    if (m === 'GET' && p === '/worker/healthz') {
      const gitSha = state.activeWorkerVersion === NEW_WORKER_VERSION ? HEAD_SHA : PREV_WORKER_SHA
      return send(200, { service: 'rblvnt.agents', status: 'ok', version: state.activeWorkerVersion, gitSha })
    }
    if (m === 'POST' && p === '/worker/mcp') {
      return send(200, { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text: 'ok' }] } })
    }
    if (m === 'GET' && p === '/pages/') return send(200, '<!doctype html><html><body>ok</body></html>', 'text/html')
    if (m === 'GET' && p === '/pages/lab/') {
      return send(200, '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head></html>', 'text/html')
    }
    if (m === 'POST' && p === '/lab/lab') {
      state.labAuditPosts.push(JSON.parse(raw || '{}'))
      return send(200, { id: 9600 + state.labAuditPosts.length })
    }

    return send(404, { error: `Unmocked ${m} ${p}` })
  })

  const baseUrl = await listenOnLoopback(server)
  return { baseUrl, state, close: () => closeServer(server) }
}

function buildCliEnv({ dbPath, manifestSha256, mockBaseUrl, runnerKeyFile, readerKeyFile, overrides = {} }) {
  return {
    PATH: process.env.PATH || '',
    RELEASE_DISPATCHER_ENABLED: 'true',
    RELEASE_TRUSTED_RUNNER: 'true',
    RELEASE_RUNNER_HOST: '127.0.0.1',
    RELEASE_RUNNER_PORT: '0',
    RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
    RELEASE_TRUSTED_COMMIT_SHA: PINNED_RUNNER_COMMIT,
    RELEASE_TRUSTED_MANIFEST_SHA256: manifestSha256,
    RELEASE_STATE_DB_PATH: dbPath,
    RELEASE_GITHUB_APP_ID: RUNNER_APP_ID,
    RELEASE_GITHUB_INSTALLATION_ID: RUNNER_INSTALL_ID,
    RELEASE_GITHUB_PRIVATE_KEY_FILE: runnerKeyFile,
    RELEASE_GITHUB_READER_APP_ID: READER_APP_ID,
    RELEASE_GITHUB_READER_INSTALLATION_ID: READER_INSTALL_ID,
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
    ...overrides,
  }
}

function buildReleaseSpec() {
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
    ttlMinutes: 180,
  }
}

test('#561 real CLI-to-adapter Reader renewal across >1h simulated clock: caches until T-5m, renews & revokes superseded token, executes release, revokes on shutdown, redacts all secrets', async () => {
  await withTempDir(async dir => {
    let clockMs = Date.parse('2026-12-28T21:00:00.000Z')
    const mock = await startSimulatedClockMock(() => clockMs)
    let handle = null
    try {
      const dbPath = path.join(dir, 'reader-1h.sqlite')
      const { runnerKeyFile, readerKeyFile } = writeTestKeyFiles(dir)
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)

      const idStore = new ReleaseIdentityStore(dbPath)
      const approver = idStore.provisionIdentity({ actor: 'rebelventures', role: 'approver', ttlDays: 30, nowIso: new Date(clockMs).toISOString() })
      const requestor = idStore.provisionIdentity({ actor: 'geministeve', role: 'requestor', ttlDays: 30, nowIso: new Date(clockMs).toISOString() })
      idStore.close()

      handle = await startReleaseRunnerCli({
        env: buildCliEnv({ dbPath, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl, runnerKeyFile, readerKeyFile }),
        argv: [],
        stdout: { write() {} },
        now: () => new Date(clockMs).toISOString(),
      })
      const base = `http://127.0.0.1:${handle.port}`
      const spec = buildReleaseSpec()

      // T = 0m: First read (during authorization) mints Reader token T1 (expires T+60m), zero Runner mints
      const auth1 = await signedPost(base, '/v1/authorizations', approver.credential, spec, new Date(clockMs).toISOString())
      assert.equal(auth1.status, 201)
      assert.equal(mock.state.readerMintedTokens.length, 1)
      assert.equal(mock.state.readerRevokedTokens.length, 0)
      assert.equal(mock.state.runnerMintedTokens.length, 0)
      const token1 = mock.state.readerMintedTokens[0]

      // T = 25m and T = 54m (6m left > 5m lead): reuses cached T1 without re-minting
      clockMs += 25 * 60 * 1000
      const auth2 = await signedPost(base, '/v1/authorizations', approver.credential, spec, new Date(clockMs).toISOString())
      assert.equal(auth2.status, 201)
      clockMs += 29 * 60 * 1000 // T = 54m
      const auth3 = await signedPost(base, '/v1/authorizations', approver.credential, spec, new Date(clockMs).toISOString())
      assert.equal(auth3.status, 201)
      assert.equal(mock.state.readerMintedTokens.length, 1, 'Must reuse cached Reader token before T-5m')
      assert.equal(mock.state.readerRevokedTokens.length, 0)

      // T = 55m (exact T-5m threshold): next read proactively mints T2 (expires T+115m) and immediately revokes superseded T1!
      clockMs += 1 * 60 * 1000 // T = 55m
      const auth4 = await signedPost(base, '/v1/authorizations', approver.credential, spec, new Date(clockMs).toISOString())
      assert.equal(auth4.status, 201)
      assert.equal(mock.state.readerMintedTokens.length, 2, 'Must refresh proactively at T-5m')
      assert.deepEqual(mock.state.readerRevokedTokens, [token1], 'Superseded token T1 must be revoked immediately on renewal')
      const token2 = mock.state.readerMintedTokens[1]
      assert.notEqual(token2, token1)

      // T = 65m (past T1 original 1-hour expiry!): full release execution succeeds cleanly with T2 for reads & Runner App for merge!
      clockMs += 10 * 60 * 1000 // T = 65m
      const exec = await signedPost(base, '/v1/releases', requestor.credential, {
        ...spec,
        authorizationId: auth4.json.authorizationId,
      }, new Date(clockMs).toISOString())
      assert.equal(exec.status, 200, JSON.stringify(exec.json))
      assert.equal(exec.json.status, 'succeeded')
      assert.equal(exec.json.mergeSha, MERGE_SHA)
      assert.equal(mock.state.readerMintedTokens.length, 2)
      assert.equal(mock.state.runnerMintedTokens.length, 1, 'Runner App minted strictly for merge write')
      assert.equal(mock.state.runnerRevokedTokens.length, 1, 'Runner merge token revoked immediately')
      assert.ok(
        mock.state.readAuthHeadersSeen.every(h => !h.includes('ghs_mrg_')),
        'GitHub reads must NEVER use Merge/Runner token'
      )

      // T = 110m (T2 hits T-5m!): triggers second renewal -> mints T3 and revokes T2
      clockMs += 45 * 60 * 1000 // T = 110m (T2 expires at T=115m)
      const freshToken3 = await handle.githubReaderProvider.getToken()
      assert.equal(mock.state.readerMintedTokens.length, 3)
      assert.equal(freshToken3, mock.state.readerMintedTokens[2])
      assert.deepEqual(mock.state.readerRevokedTokens, [token1, token2])

      // Verify full redaction of BOTH keys and ALL minted/superseded Reader tokens
      const rawText = JSON.stringify({
        t1: token1,
        t2: token2,
        t3: freshToken3,
        runnerKey: RUNNER_KEY_PEM,
        readerKey: READER_KEY_PEM,
        audit: mock.state.labAuditPosts,
      })
      const scrubbed = handle.githubReaderProvider.redact(rawText)
      assert.ok(!scrubbed.includes(token1))
      assert.ok(!scrubbed.includes(token2))
      assert.ok(!scrubbed.includes(freshToken3))
      assert.ok(!scrubbed.includes(READER_KEY_PEM))
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(token1))
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(token2))
      assert.ok(!JSON.stringify(mock.state.labAuditPosts).includes(READER_KEY_PEM))

      // Shutdown must revoke active token T3 and fail closed on any subsequent read
      await handle.shutdown()
      assert.deepEqual(mock.state.readerRevokedTokens, [token1, token2, freshToken3])
      await assert.rejects(
        () => handle.githubReaderProvider.getToken(),
        err => err.code === 'CREDENTIAL_PROVIDER_CLOSED'
      )
      handle = null
    } finally {
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

test('#561 coalesces concurrent refreshes (single-flight) and revokes superseded token once', async () => {
  let clockMs = Date.parse('2026-12-28T21:00:00.000Z')
  const mock = await startSimulatedClockMock(() => clockMs, { readerMintDelayMs: 40 })
  const provider = new GitHubReaderTokenProvider({
    appId: READER_APP_ID,
    installationId: READER_INSTALL_ID,
    privateKeyPem: READER_KEY_PEM,
    apiBase: `${mock.baseUrl}/gh`,
    refreshLeadMs: DEFAULT_READER_REFRESH_LEAD_MS,
    now: () => new Date(clockMs).toISOString(),
  })
  try {
    // 8 concurrent initial calls coalesce into strictly 1 installation check + 1 mint
    const firstBatch = await Promise.all(Array.from({ length: 8 }, () => provider.getToken()))
    assert.equal(new Set(firstBatch).size, 1)
    assert.equal(mock.state.readerInstallChecks, 1)
    assert.equal(mock.state.readerMintedTokens.length, 1)
    assert.ok(provider.getStats().coalescedWaits >= 7)

    // Advance to T-5m -> 8 concurrent refresh calls coalesce into strictly 1 renewal + 1 revocation of T1
    clockMs += 55 * 60 * 1000
    const secondBatch = await Promise.all(Array.from({ length: 8 }, () => provider.getToken()))
    assert.equal(new Set(secondBatch).size, 1)
    assert.notEqual(secondBatch[0], firstBatch[0])
    assert.equal(mock.state.readerInstallChecks, 2)
    assert.equal(mock.state.readerMintedTokens.length, 2)
    assert.deepEqual(mock.state.readerRevokedTokens, [firstBatch[0]])
  } finally {
    await provider.close()
    await mock.close()
  }
})

test('#561 fails closed on suspended/revoked installation, scope/repo/TTL drift, externally revoked 401 token, and failed refresh without stale or merge fallback', async () => {
  let clockMs = Date.parse('2026-12-28T21:00:00.000Z')
  const mock = await startSimulatedClockMock(() => clockMs)
  const provider = new GitHubReaderTokenProvider({
    appId: READER_APP_ID,
    installationId: READER_INSTALL_ID,
    privateKeyPem: READER_KEY_PEM,
    apiBase: `${mock.baseUrl}/gh`,
    mergeAppId: RUNNER_APP_ID,
    mergeInstallationId: RUNNER_INSTALL_ID,
    mergePrivateKeyPem: RUNNER_KEY_PEM,
    now: () => new Date(clockMs).toISOString(),
  })
  const gh = new GitHubReleaseAdapter({
    apiBase: `${mock.baseUrl}/gh`,
    pagesSiteBase: `${mock.baseUrl}/pages`,
    readTokenProvider: provider,
    requireLeaseGuard: false,
  })

  try {
    // Initial valid read mints T1
    const pr0 = await gh.getPullRequest({ repo: 'rebelventures/rblvnt', prNumber: 48 })
    assert.equal(pr0.headSha, HEAD_SHA)
    const t1 = mock.state.readerMintedTokens[0]

    // 1. Externally revoked token (HTTP 401 on read) while installation healthy -> invalidates T1 and refreshes ONCE to T2
    mock.state.force401Tokens.add(t1)
    const pr1 = await gh.getPullRequest({ repo: 'rebelventures/rblvnt', prNumber: 48 })
    assert.equal(pr1.headSha, HEAD_SHA)
    assert.equal(mock.state.readerMintedTokens.length, 2)
    assert.ok(mock.state.readerRevokedTokens.includes(t1))
    const t2 = mock.state.readerMintedTokens[1]

    // 2. Failed refresh at T-4m (T2 still has 4m before expiry!): MUST fail closed without stale fallback or merge fallback!
    clockMs += 56 * 60 * 1000 // T = 56m (4m left on T2)
    mock.state.readerMintHttpStatus = 500
    await assert.rejects(
      () => gh.getPullRequest({ repo: 'rebelventures/rblvnt', prNumber: 48 }),
      err => err.code === 'CREDENTIAL_MINT_FAILED'
    )
    assert.equal(provider.getStats().hasActiveToken, false, 'Cache must be cleared on failed refresh (no stale fallback)')
    assert.ok(mock.state.readerRevokedTokens.includes(t2), 'Previous token must be revoked on failed refresh')
    assert.equal(mock.state.runnerMintedTokens.length, 0, 'Must NEVER fall back to Merge/Runner App')
    mock.state.readerMintHttpStatus = 201

    // 3. Suspended installation -> fails closed CREDENTIAL_INACTIVE
    mock.state.readerInstallation.suspended_at = '2026-12-28T21:56:00Z'
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'CREDENTIAL_INACTIVE'
    )
    mock.state.readerInstallation.suspended_at = null

    // 4. Revoked/deleted installation (HTTP 404) -> fails closed UNVERIFIED_CREDENTIAL_POLICY
    mock.state.readerInstallHttpStatus = 404
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'UNVERIFIED_CREDENTIAL_POLICY'
    )
    mock.state.readerInstallHttpStatus = 200

    // 5. Scope drift on installation (extra write or missing actions) -> EXCESSIVE_PRIVILEGE / CREDENTIAL_SCOPE_MISMATCH
    mock.state.readerInstallation.permissions = { ...REQUIRED_GH_READER_PERMISSIONS, contents: 'write' }
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
    mock.state.readerInstallation.permissions = { ...REQUIRED_GH_READER_PERMISSIONS, workflows: 'read' }
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
    mock.state.readerInstallation.permissions = { checks: 'read', contents: 'read', metadata: 'read', pull_requests: 'read' }
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'CREDENTIAL_SCOPE_MISMATCH'
    )
    mock.state.readerInstallation.permissions = { ...REQUIRED_GH_READER_PERMISSIONS }

    // 6. Repository selection drift ('all' or extra repo on minted token) -> EXCESSIVE_PRIVILEGE + immediate revocation of bad token!
    mock.state.readerInstallation.repository_selection = 'all'
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
    mock.state.readerInstallation.repository_selection = 'selected'

    const mintCountBeforeBadToken = mock.state.readerMintedTokens.length
    mock.state.readerMintReposOverride = [{ full_name: 'rebelventures/rblvnt' }, { full_name: 'rebelventures/other' }]
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'EXCESSIVE_PRIVILEGE'
    )
    assert.equal(mock.state.readerMintedTokens.length, mintCountBeforeBadToken + 1)
    assert.ok(
      mock.state.readerRevokedTokens.includes(mock.state.readerMintedTokens[mintCountBeforeBadToken]),
      'Rejected over-scoped minted Reader token must be revoked immediately'
    )
    mock.state.readerMintReposOverride = null

    // 7. Excessive TTL (>65m) or already-expired minted token -> rejected & revoked immediately
    mock.state.readerTokenTtlMs = 120 * 60 * 1000
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'CREDENTIAL_TTL_EXCEEDED'
    )
    mock.state.readerTokenTtlMs = -1000
    await assert.rejects(
      () => provider.getToken(),
      err => err.code === 'CREDENTIAL_EXPIRED'
    )
    mock.state.readerTokenTtlMs = 60 * 60 * 1000
    assert.equal(mock.state.runnerMintedTokens.length, 0, 'Merge/Runner App must never be called during Reader failures')
  } finally {
    await provider.close()
    await mock.close()
  }
})

test('#561 CLI enforces protected key files, rejects static Reader token / inline PEM / shared Runner-Reader identity, and keeps disabled startup unchanged', async () => {
  await withTempDir(async dir => {
    const dbPath = path.join(dir, 'cli-guards.sqlite')
    const { runnerKeyFile, readerKeyFile } = writeTestKeyFiles(dir)
    const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
    const sink = { write() {} }

    const validEnv = buildCliEnv({
      dbPath,
      manifestSha256: manifest.manifestSha256,
      mockBaseUrl: 'http://127.0.0.1:18788',
      runnerKeyFile,
      readerKeyFile,
    })

    // 1. Static startup-only RELEASE_GITHUB_READ_TOKEN rejected fail-closed
    await assert.rejects(
      () => startReleaseRunnerCli({ env: { ...validEnv, RELEASE_GITHUB_READ_TOKEN: 'static-forbidden-reader-token-123456' }, argv: [], stdout: sink }),
      err => err.code === 'INVALID_PROVIDER_CONFIG'
    )

    // 2. Inline PEM env vars rejected fail-closed (protected key file inputs only)
    await assert.rejects(
      () => startReleaseRunnerCli({ env: { ...validEnv, RELEASE_GITHUB_PRIVATE_KEY_PEM: RUNNER_KEY_PEM }, argv: [], stdout: sink }),
      err => err.code === 'INVALID_PROVIDER_CONFIG'
    )
    await assert.rejects(
      () => startReleaseRunnerCli({ env: { ...validEnv, RELEASE_GITHUB_READER_PRIVATE_KEY_PEM: READER_KEY_PEM }, argv: [], stdout: sink }),
      err => err.code === 'INVALID_PROVIDER_CONFIG'
    )

    // 3. Shared App ID, Installation ID, or identical RSA keypair rejected with SHARED_CREDENTIAL
    await assert.rejects(
      () => startReleaseRunnerCli({ env: { ...validEnv, RELEASE_GITHUB_READER_APP_ID: RUNNER_APP_ID }, argv: [], stdout: sink }),
      err => err.code === 'SHARED_CREDENTIAL'
    )
    await assert.rejects(
      () => startReleaseRunnerCli({ env: { ...validEnv, RELEASE_GITHUB_READER_INSTALLATION_ID: RUNNER_INSTALL_ID }, argv: [], stdout: sink }),
      err => err.code === 'SHARED_CREDENTIAL'
    )
    await assert.rejects(
      () => startReleaseRunnerCli({ env: { ...validEnv, RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: runnerKeyFile }, argv: [], stdout: sink }),
      err => err.code === 'SHARED_CREDENTIAL'
    )

    // 4. Unchanged disabled startup requires zero GitHub/Cloudflare key files and rejects mutating calls with 503
    const disabledHandle = await startReleaseRunnerCli({
      env: {
        PATH: process.env.PATH || '',
        RELEASE_DISPATCHER_ENABLED: 'false',
        RELEASE_RUNNER_HOST: '127.0.0.1',
        RELEASE_RUNNER_PORT: '0',
        RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
        RELEASE_STATE_DB_PATH: path.join(dir, 'disabled-561.sqlite'),
      },
      argv: [],
      stdout: sink,
    })
    try {
      const base = `http://127.0.0.1:${disabledHandle.port}`
      const health = await (await fetch(`${base}/healthz`)).json()
      assert.equal(health.ok, true)
      assert.equal(health.enabled, false)
      assert.equal(health.status, 'DISPATCHER_DISABLED')
      assert.equal(health.durableState, true)
      const mut = await fetch(`${base}/v1/releases`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
      assert.equal(mut.status, 503)
    } finally {
      await disabledHandle.shutdown()
    }
  })
})

test('#564 regression: Reader renewal and close fail closed with sanitized errors on DELETE 503, attempt replacement cleanup, and allow retry until confirmed', async () => {
  // 1. Exact #564 repro: valid 1h Reader tokens, refresh at T+55m with 503 on BOTH DELETE /installation/token calls
  {
    let clockMs = Date.parse('2026-12-28T21:00:00.000Z')
    const mock = await startSimulatedClockMock(() => clockMs)
    const provider = new GitHubReaderTokenProvider({
      appId: READER_APP_ID,
      installationId: READER_INSTALL_ID,
      privateKeyPem: READER_KEY_PEM,
      apiBase: `${mock.baseUrl}/gh`,
      refreshLeadMs: DEFAULT_READER_REFRESH_LEAD_MS,
      now: () => new Date(clockMs).toISOString(),
    })
    try {
      const t1 = await provider.getToken()
      assert.equal(mock.state.readerMintedTokens.length, 1)
      assert.equal(provider.getStats().revocations, 0)

      // Advance to T+55m and fail BOTH superseded & replacement DELETE calls with 503
      clockMs += 55 * 60 * 1000
      mock.state.readerRevokeHttpStatus = 503
      await assert.rejects(
        () => provider.getToken(),
        err => (
          err.code === 'CREDENTIAL_REVOKE_FAILED' &&
          !err.message.includes(t1) &&
          !err.message.includes(mock.state.readerMintedTokens[1]) &&
          !err.message.includes(READER_KEY_PEM)
        )
      )
      const t2 = mock.state.readerMintedTokens[1]
      assert.ok(t2 && t2 !== t1)
      assert.equal(provider.getStats().mints, 2)
      assert.equal(provider.getStats().revocations, 0)
      assert.equal(provider.getStats().hasActiveToken, false, 'Must NOT cache replacement token after unresolved renewal cleanup')
      assert.equal(provider.getStats().cleanupBlocked, true, 'Provider must latch failed while revocation cleanup is unresolved')
      assert.equal(provider.getStats().unrevokedCount, 2, 'Both T1 and T2 must remain tracked as unrevoked')
      assert.deepEqual(mock.state.readerRevokeAttempts, [t1, t2], 'Must attempt DELETE on superseded T1 AND replacement cleanup on T2')

      // #567 regression: calling getToken() AGAIN before close() while DELETE stays 503 MUST NOT mint T3 or return any token
      await assert.rejects(
        () => provider.getToken(),
        err => (
          err.code === 'CREDENTIAL_REVOKE_FAILED' &&
          err.unrevokedCount === 2 &&
          !err.message.includes(t1) &&
          !err.message.includes(t2) &&
          !err.message.includes(READER_KEY_PEM)
        )
      )
      assert.equal(provider.getStats().mints, 2, 'Retry before close() must NOT mint a 3rd token while cleanup is unresolved')
      assert.equal(mock.state.readerMintedTokens.length, 2, 'Backend must NOT receive a 3rd mint request')
      assert.equal(provider.getStats().hasActiveToken, false)
      assert.equal(provider.getStats().unrevokedCount, 2)
      assert.deepEqual(mock.state.readerRevokeAttempts, [t1, t2])

      // close() while DELETE still returns 503 MUST fail closed (NOT silently return closed=true!)
      await assert.rejects(
        () => provider.close(),
        err => (
          err.code === 'CREDENTIAL_REVOKE_FAILED' &&
          err.failedRevocations === 2 &&
          !err.message.includes(t1) &&
          !err.message.includes(t2)
        )
      )
      assert.equal(provider.getStats().revocations, 0)
      assert.equal(provider.getStats().unrevokedCount, 2)
      assert.equal(mock.state.readerRevokeAttempts.length, 4, 'close() must retry BOTH unrevoked leases')

      // Once DELETE recovers to 204, retry close() confirms both revocations cleanly
      mock.state.readerRevokeHttpStatus = 204
      const closed = await provider.close()
      assert.equal(closed.closed, true)
      assert.equal(closed.mints, 2)
      assert.equal(closed.revocations, 2)
      assert.equal(closed.unrevokedCount, 0)
      assert.deepEqual(mock.state.readerRevokedTokens, [t1, t2])

      // Closed latched instance remains unusable; fresh provider instance recovers cleanly after cleanup confirmation
      await assert.rejects(
        () => provider.getToken(),
        err => err.code === 'CREDENTIAL_PROVIDER_CLOSED'
      )
      const freshProvider = new GitHubReaderTokenProvider({
        appId: READER_APP_ID,
        installationId: READER_INSTALL_ID,
        privateKeyPem: READER_KEY_PEM,
        apiBase: `${mock.baseUrl}/gh`,
        refreshLeadMs: DEFAULT_READER_REFRESH_LEAD_MS,
        now: () => new Date(clockMs).toISOString(),
      })
      try {
        const t3 = await freshProvider.getToken()
        assert.ok(t3 && t3 !== t1 && t3 !== t2)
        assert.equal(freshProvider.getStats().mints, 1)
        const freshClosed = await freshProvider.close()
        assert.equal(freshClosed.closed, true)
        assert.equal(freshClosed.revocations, 1)
        assert.equal(freshClosed.unrevokedCount, 0)
        assert.deepEqual(mock.state.readerRevokedTokens, [t1, t2, t3])
      } finally {
        await freshProvider.close()
      }
    } finally {
      mock.state.readerRevokeHttpStatus = 204
      await provider.close()
      await mock.close()
    }
  }

  // 2. Renewal where superseded T1 returns 503 and replacement T2 cleanup returns 204 -> still fails closed, T2 revoked, T1 retried on close()
  {
    let clockMs = Date.parse('2026-12-28T21:00:00.000Z')
    const mock = await startSimulatedClockMock(() => clockMs)
    const provider = new GitHubReaderTokenProvider({
      appId: READER_APP_ID,
      installationId: READER_INSTALL_ID,
      privateKeyPem: READER_KEY_PEM,
      apiBase: `${mock.baseUrl}/gh`,
      refreshLeadMs: DEFAULT_READER_REFRESH_LEAD_MS,
      now: () => new Date(clockMs).toISOString(),
    })
    try {
      const t1 = await provider.getToken()
      clockMs += 55 * 60 * 1000
      mock.state.readerRevokeStatusQueue.push(503, 204)
      await assert.rejects(
        () => provider.getToken(),
        err => (
          err.code === 'CREDENTIAL_REVOKE_FAILED' &&
          !err.message.includes(t1) &&
          !err.message.includes(mock.state.readerMintedTokens[1])
        )
      )
      const t2 = mock.state.readerMintedTokens[1]
      assert.equal(provider.getStats().hasActiveToken, false)
      assert.equal(provider.getStats().cleanupBlocked, true)
      assert.equal(provider.getStats().revocations, 1)
      assert.equal(provider.getStats().unrevokedCount, 1)
      assert.deepEqual(mock.state.readerRevokedTokens, [t2], 'Replacement T2 must be revoked cleanly when superseded T1 revoke fails')

      // #567 regression: retry getToken() before close() stays blocked even when only T1 remains unrevoked
      await assert.rejects(
        () => provider.getToken(),
        err => err.code === 'CREDENTIAL_REVOKE_FAILED' && err.unrevokedCount === 1 && !err.message.includes(t1)
      )
      assert.equal(provider.getStats().mints, 2)
      assert.equal(mock.state.readerMintedTokens.length, 2)

      const closed = await provider.close()
      assert.equal(closed.closed, true)
      assert.equal(closed.revocations, 2)
      assert.deepEqual(mock.state.readerRevokedTokens, [t2, t1])
    } finally {
      mock.state.readerRevokeHttpStatus = 204
      await provider.close()
      await mock.close()
    }
  }

  // 3. CLI shutdown() surfaces sanitized CREDENTIAL_REVOKE_FAILED on DELETE 503 while still closing the server cleanly
  await withTempDir(async dir => {
    let clockMs = Date.parse('2026-12-28T21:00:00.000Z')
    const mock = await startSimulatedClockMock(() => clockMs)
    let handle = null
    try {
      const dbPath = path.join(dir, 'shutdown-503.sqlite')
      const { runnerKeyFile, readerKeyFile } = writeTestKeyFiles(dir)
      const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, CODE_ROOT)
      handle = await startReleaseRunnerCli({
        env: buildCliEnv({ dbPath, manifestSha256: manifest.manifestSha256, mockBaseUrl: mock.baseUrl, runnerKeyFile, readerKeyFile }),
        argv: [],
        stdout: { write() {} },
        now: () => new Date(clockMs).toISOString(),
      })
      const t1 = await handle.githubReaderProvider.getToken()
      mock.state.readerRevokeHttpStatus = 503
      await assert.rejects(
        () => handle.shutdown(),
        err => err.code === 'CREDENTIAL_REVOKE_FAILED' && !err.message.includes(t1)
      )
      assert.equal(handle.runner.server.listening, false, 'HTTP server must still close even when Reader token revocation fails')

      // Retry shutdown once DELETE recovers -> succeeds cleanly
      mock.state.readerRevokeHttpStatus = 204
      await handle.shutdown()
      assert.deepEqual(mock.state.readerRevokedTokens, [t1])
      handle = null
    } finally {
      mock.state.readerRevokeHttpStatus = 204
      try {
        if (handle) await handle.shutdown()
      } finally {
        await mock.close()
      }
    }
  })
})

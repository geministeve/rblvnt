import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  CloudflareReleaseAdapter,
  computeWorkerBundleDigest,
} from './release-adapters.mjs'
import {
  ReleaseDispatcher,
  SqliteReleaseStateStore,
  sha256Hex,
} from './release-dispatcher.mjs'

const HEAD_SHA = 'eb5350b23eb54a39dd4523a5590316b07f6fa90b'
const BASE_SHA = '7d922cd08fb26c2607ad1537294119e276f555fd'
const INTEGRATION_SHA = 'b49f96dab91b1c21cb521711807a930f69ac6077'
const PREV_WORKER_VERSION = 'abdf7df5-2eba-417b-8e7c-e85ae948d91a'
const NEW_WORKER_VERSION = '1a31c3c0-3445-4050-8959-d585318d1909'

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

const SAMPLE_MODULES_SAFE = Object.freeze({
  'worker.js': `import { labResearchQueue } from './lab-research-registry.js'
import { labCounts } from './lab-queue.js'
const cfg = { model:'openrouter/free', provider:{max_price:{prompt:0,completion:0,request:0}}, redirect:'error' }
export default { async fetch() { return Response.json({ ok: true, cfg, labResearchQueue, labCounts }) } }
`,
  'lab-research-registry.js': 'export function labResearchQueue() { return { counts: {} } }\n',
  'lab-queue.js': 'export function labCounts() { return { open: 0 } }\n',
})

const BUNDLE_DIGEST = computeWorkerBundleDigest({
  wranglerJsonc: SAMPLE_WRANGLER_SAFE,
  modules: SAMPLE_MODULES_SAFE,
})

test('#708/#713 regression: HTTP 200 POST /deployments readback requires intended version at sole 100% and rejects ambiguous results', async () => {
  let activeVer = PREV_WORKER_VERSION
  let trafficGets = 0
  let getDeploymentsOverride = null

  const makeAdapter = (postResponseBody) => new CloudflareReleaseAdapter({
    apiBase: 'https://cf.test/client/v4',
    workerOrigin: 'https://worker.test',
    allowedOrigins: ['https://cf.test', 'https://worker.test'],
    leaseGuard: () => true,
    credentialBroker: {
      async acquireCloudflareDeployToken() {
        return { accountId: 'acct-1', token: 'tok-1' }
      },
    },
    githubAdapter: {
      async getFileText({ path: filePath }) {
        const key = String(filePath).replace(/^rblvnt\.agents\//, '')
        if (key === 'wrangler.jsonc') return SAMPLE_WRANGLER_SAFE
        if (key in SAMPLE_MODULES_SAFE) return SAMPLE_MODULES_SAFE[key]
        throw new Error(`Unexpected filePath: ${filePath}`)
      },
      async verifyIntegrationCommit() { return true },
    },
    fetchImpl: async (url, init = {}) => {
      const u = String(url)
      const method = (init.method || 'GET').toUpperCase()
      if (u.endsWith('/versions') && method === 'POST') {
        return new Response(JSON.stringify({ success: true, result: { id: NEW_WORKER_VERSION } }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (u.endsWith('/deployments') && method === 'POST') {
        activeVer = NEW_WORKER_VERSION
        return new Response(JSON.stringify(postResponseBody), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (u.endsWith('/deployments') && method === 'GET') {
        trafficGets += 1
        const body = getDeploymentsOverride
          ? getDeploymentsOverride()
          : { success: true, result: { deployments: [{ id: 'dep-1', versions: [{ version_id: activeVer, percentage: 100 }] }] } }
        return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (u.endsWith('/healthz') && method === 'GET') {
        const sha = activeVer === NEW_WORKER_VERSION ? HEAD_SHA : BASE_SHA.slice(0, 7)
        return new Response(JSON.stringify({ status: 'ok', service: 'rblvnt.agents', gitSha: sha }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      throw new Error(`Unexpected fetch: ${method} ${u}`)
    },
  })

  const baseDeployArgs = {
    repo: 'rebelventures/rblvnt',
    baseBranch: 'rblvnt.agents',
    workerName: 'rblvnt-agents',
    headSha: HEAD_SHA,
    baseSha: BASE_SHA,
    integrationSha: INTEGRATION_SHA,
    artifactDigest: BUNDLE_DIGEST,
    previousVersionId: PREV_WORKER_VERSION,
    fenceToken: 1,
    scope: 'worker_deploy_only',
  }

  // 1. Omitted versions in HTTP 200 POST /deployments -> confirmed via independent GET /deployments at sole 100%
  const res1 = await makeAdapter({ success: true, result: { id: 'dep-post-no-versions' } }).deployWorker(baseDeployArgs)
  assert.equal(res1.versionId, NEW_WORKER_VERSION)
  assert.equal(res1.trafficSwitched, true)
  assert.equal(res1.healthOk, true)
  assert.equal(res1.deployedSha, HEAD_SHA)
  assert.equal(res1.previousGitSha, BASE_SHA.slice(0, 7))
  assert.ok(trafficGets >= 1, 'Expected independent GET /deployments readback')

  // 2. Nested result.deployment.versions with numeric-string '100' -> confirmed directly
  activeVer = PREV_WORKER_VERSION
  const res2 = await makeAdapter({
    success: true,
    result: { deployment: { id: 'dep-nested', versions: [{ version_id: NEW_WORKER_VERSION, percentage: '100' }] } },
  }).deployWorker(baseDeployArgs)
  assert.equal(res2.versionId, NEW_WORKER_VERSION)
  assert.equal(res2.trafficSwitched, true)
  assert.equal(res2.healthOk, true)

  // 3. Negative: omitted versions in POST, independent GET /deployments shows split 50/50 traffic -> MUST REJECT
  activeVer = PREV_WORKER_VERSION
  getDeploymentsOverride = () => ({
    success: true,
    result: {
      deployments: [{
        id: 'dep-split',
        versions: [
          { version_id: NEW_WORKER_VERSION, percentage: 50 },
          { version_id: PREV_WORKER_VERSION, percentage: 50 },
        ],
      }],
    },
  })
  await assert.rejects(
    makeAdapter({ success: true, result: { id: 'dep-post-no-versions' } }).deployWorker(baseDeployArgs),
    err => err.code === 'TRAFFIC_SUCCESSOR_TAKEOVER' && err.requiresManualIntervention === true
  )

  // 4. Negative: omitted versions in POST, GET /deployments shows non-100 percentage total (90%) -> MUST REJECT
  activeVer = PREV_WORKER_VERSION
  getDeploymentsOverride = () => ({
    success: true,
    result: {
      deployments: [{
        id: 'dep-partial',
        versions: [{ version_id: NEW_WORKER_VERSION, percentage: 90 }],
      }],
    },
  })
  await assert.rejects(
    makeAdapter({ success: true, result: { id: 'dep-post-no-versions' } }).deployWorker(baseDeployArgs),
    err => err.code === 'TRAFFIC_UNCERTAIN' && err.requiresManualIntervention === true
  )

  // 5. Negative: POST explicitly returns ambiguous split versions -> MUST NOT confirm active
  activeVer = PREV_WORKER_VERSION
  getDeploymentsOverride = null
  await assert.rejects(
    makeAdapter({
      success: true,
      result: {
        id: 'dep-post-split',
        versions: [
          { version_id: NEW_WORKER_VERSION, percentage: 50 },
          { version_id: PREV_WORKER_VERSION, percentage: 50 },
        ],
      },
    }).deployWorker(baseDeployArgs),
    err => err.code === 'DEPLOY_RESPONSE_LOST'
  )
})

test('#708/#713 regression: rollbackWorker matches abbreviated /healthz gitSha against expected revision and rejects mismatched, unpinned, or split results', async () => {
  const runRollback = async ({
    healthzGitSha,
    expectedGitSha,
    failedHeadSha = HEAD_SHA,
    postBody = { success: true, result: { id: 'dep-rb-no-versions' } },
    postGetDeployments = null,
  }) => {
    let activeVer = NEW_WORKER_VERSION
    let trafficGets = 0
    const cf = new CloudflareReleaseAdapter({
      apiBase: 'https://cf.test/client/v4',
      workerOrigin: 'https://worker.test',
      allowedOrigins: ['https://cf.test', 'https://worker.test'],
      leaseGuard: () => true,
      credentialBroker: {
        async acquireCloudflareDeployToken() {
          return { accountId: 'acct-1', token: 'tok-1' }
        },
      },
      fetchImpl: async (url, init = {}) => {
        const u = String(url)
        const method = (init.method || 'GET').toUpperCase()
        if (u.endsWith('/deployments') && method === 'GET') {
          trafficGets += 1
          if (trafficGets > 1 && postGetDeployments) {
            return new Response(JSON.stringify(postGetDeployments), { status: 200, headers: { 'content-type': 'application/json' } })
          }
          return new Response(JSON.stringify({
            success: true,
            result: { deployments: [{ id: 'dep-get', versions: [{ version_id: activeVer, percentage: 100 }] }] },
          }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        if (u.endsWith('/deployments') && method === 'POST') {
          activeVer = PREV_WORKER_VERSION
          return new Response(JSON.stringify(postBody), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        if (u.endsWith('/healthz') && method === 'GET') {
          return new Response(JSON.stringify({ status: 'ok', service: 'rblvnt.agents', gitSha: healthzGitSha }), { status: 200, headers: { 'content-type': 'application/json' } })
        }
        throw new Error(`Unexpected fetch: ${method} ${u}`)
      },
    })
    const rb = await cf.rollbackWorker({
      workerName: 'rblvnt-agents',
      versionId: PREV_WORKER_VERSION,
      failedVersionId: NEW_WORKER_VERSION,
      expectedGitSha,
      failedHeadSha,
      fenceToken: 1,
      scope: 'worker_deploy_only',
    })
    return { rb, trafficGets }
  }

  // 1. Positive: omitted POST versions confirmed via GET sole 100% readback + 7-char /healthz gitSha matching expected 40-char revision
  const okRes = await runRollback({ healthzGitSha: '7d922cd', expectedGitSha: BASE_SHA })
  assert.equal(okRes.rb.ok, true)
  assert.equal(okRes.rb.restoredVersionId, PREV_WORKER_VERSION)
  assert.equal(okRes.rb.postRollbackHealthOk, true)
  assert.equal(okRes.rb.restoredGitSha, '7d922cd')
  assert.ok(okRes.trafficGets >= 2, 'Expected pre-rollback and post-rollback GET /deployments readbacks')

  // 2. Negative: valid 7-char hex that does NOT match expected revision -> MUST REJECT
  const wrongHex = await runRollback({ healthzGitSha: 'deadbee', expectedGitSha: BASE_SHA })
  assert.equal(wrongHex.rb.ok, false)
  assert.equal(wrongHex.rb.postRollbackHealthOk, false)
  assert.equal(wrongHex.rb.restoredGitSha, null)

  // 3. Negative: abbreviated 7-char SHA when expectedGitSha is omitted -> MUST REJECT (never accept on hex format alone)
  const unpinnedShort = await runRollback({ healthzGitSha: '7d922cd', expectedGitSha: null })
  assert.equal(unpinnedShort.rb.ok, false)
  assert.equal(unpinnedShort.rb.postRollbackHealthOk, false)

  // 4. Negative: /healthz still reporting failed release's abbreviated or full SHA -> MUST REJECT
  const failedShaShort = await runRollback({ healthzGitSha: 'eb5350b', expectedGitSha: BASE_SHA })
  assert.equal(failedShaShort.rb.ok, false)
  assert.equal(failedShaShort.rb.postRollbackHealthOk, false)

  // 5. Negative: independent rollback GET /deployments readback shows split 50/50 traffic -> MUST REJECT
  const splitRollback = await runRollback({
    healthzGitSha: '7d922cd',
    expectedGitSha: BASE_SHA,
    postGetDeployments: {
      success: true,
      result: {
        deployments: [{
          id: 'dep-rb-split',
          versions: [
            { version_id: PREV_WORKER_VERSION, percentage: 50 },
            { version_id: NEW_WORKER_VERSION, percentage: 50 },
          ],
        }],
      },
    },
  })
  assert.equal(splitRollback.rb.ok, false)
  assert.equal(splitRollback.rb.restoredVersionId, null)
  assert.equal(splitRollback.rb.postRollbackHealthOk, false)

  // 6. Negative: independent rollback GET /deployments readback shows non-100 total (80%) -> MUST REJECT
  const partialRollback = await runRollback({
    healthzGitSha: '7d922cd',
    expectedGitSha: BASE_SHA,
    postGetDeployments: {
      success: true,
      result: {
        deployments: [{
          id: 'dep-rb-partial',
          versions: [{ version_id: PREV_WORKER_VERSION, percentage: 80 }],
        }],
      },
    },
  })
  assert.equal(partialRollback.rb.ok, false)
  assert.equal(partialRollback.rb.restoredVersionId, null)
})

test('#708/#713 regression: ReleaseDispatcher plumbs expectedGitSha and failedHeadSha into rollbackWorker', async () => {
  const STEVE_CRED = 'steve-revocable-requestor-secret-708-test'
  const SIRENA_CRED = 'sirena-independent-approver-secret-708-test'
  const nowIso = '2027-01-01T16:00:00.000Z'
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-708-'))
  const dbPath = path.join(tmpDir, 'state.sqlite')
  const stateStore = new SqliteReleaseStateStore(dbPath)
  let capturedRollbackCall = null

  try {
    const dispatcher = new ReleaseDispatcher({
      env: { RELEASE_DISPATCHER_ENABLED: 'true' },
      dispatcherOrigin: 'protected-trusted-dispatcher',
      stateStore,
      now: () => nowIso,
      identities: [
        { actor: 'steve-requestor', role: 'requestor', credentialDigest: sha256Hex(STEVE_CRED), revoked: false, scopes: ['release_request'] },
        { actor: 'sirena-approver', role: 'approver', credentialDigest: sha256Hex(SIRENA_CRED), revoked: false, scopes: ['release_authorize'] },
      ],
      github: {
        async getPullRequest() {
          return {
            number: 71,
            state: 'open',
            draft: false,
            mergeable: true,
            mergeableState: 'clean',
            headSha: HEAD_SHA,
            baseBranch: 'rblvnt.agents',
            baseSha: BASE_SHA,
            integrationSha: INTEGRATION_SHA,
            author: 'geministeve',
            headRepo: 'geministeve/rblvnt',
            changedFiles: ['worker.js'],
          }
        },
        async getBranchHead() { return BASE_SHA },
        async getBranchProtection() { return { enforced: true, bypassCount: 0 } },
        async getReviews() { return [{ reviewer: 'sirena-approver', state: 'APPROVED', commitId: HEAD_SHA }] },
        async getChecks() {
          return [{ name: 'worker-tests', status: 'completed', conclusion: 'success', headSha: HEAD_SHA, baseSha: BASE_SHA, integrationSha: INTEGRATION_SHA, trusted: true, runId: 'run-102' }]
        },
      },
      billingGuard: { async verify() { return { passed: true, estimatedMonthlyCostUsd: 0, paidTriggersDisabled: true } } },
      cloudflare: {
        async deployWorker() {
          return { versionId: NEW_WORKER_VERSION, deployedSha: HEAD_SHA, previousGitSha: '7d922cd', trafficSwitched: true, healthOk: true }
        },
        async rollbackWorker(args) {
          capturedRollbackCall = args
          return { ok: true, restoredVersionId: PREV_WORKER_VERSION, postRollbackHealthOk: true, restoredGitSha: '7d922cd' }
        },
      },
      smokeRunner: {
        async run() { return { ok: false, detail: 'simulated post-deploy smoke failure' } },
      },
      labAudit: { async record() { return { ok: true } } },
    })

    const orderedPlan = [
      { action: 'deploy_worker', target: 'rblvnt-agents' },
      { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' },
    ]
    const rollbackPlan = [
      { action: 'rollback_worker', target: 'rblvnt-agents', previousVersionOrSha: PREV_WORKER_VERSION },
    ]

    const auth = await dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED,
      repo: 'rebelventures/rblvnt',
      prNumber: 71,
      headSha: HEAD_SHA,
      baseBranch: 'rblvnt.agents',
      baseSha: BASE_SHA,
      integrationSha: INTEGRATION_SHA,
      targetEnv: 'rblvnt-agents',
      artifactDigest: BUNDLE_DIGEST,
      orderedPlan,
      rollbackPlan,
    })

    const result = await dispatcher.executeRelease({
      requestorCredential: STEVE_CRED,
      authorizationId: auth.authorizationId,
      attemptId: 'attempt-708-test',
      repo: 'rebelventures/rblvnt',
      prNumber: 71,
      headSha: HEAD_SHA,
      baseBranch: 'rblvnt.agents',
      baseSha: BASE_SHA,
      integrationSha: INTEGRATION_SHA,
      targetEnv: 'rblvnt-agents',
      artifactDigest: BUNDLE_DIGEST,
      orderedPlan,
      rollbackPlan,
    })
    assert.equal(result.status, 'rolled_back')
    assert.equal(result.rollback.ok, true)
    assert.ok(capturedRollbackCall, 'Expected rollbackWorker to be invoked')
    assert.equal(capturedRollbackCall.expectedGitSha, '7d922cd')
    assert.equal(capturedRollbackCall.failedHeadSha, HEAD_SHA)
  } finally {
    stateStore.close()
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  CloudflareReleaseAdapter,
  computeWorkerBundleDigest,
  inspectDeploymentPostResponse,
  matchesRollbackHealthSha,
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

  // 6. Negative (#764): conflicting envelopes (result.versions sole 100% + result.deployment.versions split 50/50) -> MUST REJECT
  activeVer = PREV_WORKER_VERSION
  getDeploymentsOverride = null
  await assert.rejects(
    makeAdapter({
      success: true,
      result: {
        id: 'dep-post-conflict',
        versions: [{ version_id: NEW_WORKER_VERSION, percentage: 100 }],
        deployment: {
          versions: [
            { version_id: NEW_WORKER_VERSION, percentage: 50 },
            { version_id: PREV_WORKER_VERSION, percentage: 50 },
          ],
        },
      },
    }).deployWorker(baseDeployArgs),
    err => err.code === 'DEPLOY_RESPONSE_LOST'
  )

  // 7. Negative (#764/#127): explicit sole 100% POST vs GET /deployments disagreement (GET shows traffic unchanged on prevVer) -> MUST REJECT
  activeVer = PREV_WORKER_VERSION
  getDeploymentsOverride = () => ({
    success: true,
    result: {
      deployments: [{
        id: 'dep-get-disagree-prev',
        versions: [{ version_id: PREV_WORKER_VERSION, percentage: 100 }],
      }],
    },
  })
  await assert.rejects(
    makeAdapter({
      success: true,
      result: { id: 'dep-post-sole', versions: [{ version_id: NEW_WORKER_VERSION, percentage: 100 }] },
    }).deployWorker(baseDeployArgs),
    err => err.code === 'DEPLOY_TRAFFIC_UNCHANGED'
  )

  // 8. Negative (#764/#127): explicit sole 100% POST vs GET /deployments split disagreement -> MUST REJECT
  activeVer = PREV_WORKER_VERSION
  getDeploymentsOverride = () => ({
    success: true,
    result: {
      deployments: [{
        id: 'dep-get-disagree-split',
        versions: [
          { version_id: NEW_WORKER_VERSION, percentage: 50 },
          { version_id: PREV_WORKER_VERSION, percentage: 50 },
        ],
      }],
    },
  })
  await assert.rejects(
    makeAdapter({
      success: true,
      result: { id: 'dep-post-sole', versions: [{ version_id: NEW_WORKER_VERSION, percentage: 100 }] },
    }).deployWorker(baseDeployArgs),
    err => err.code === 'TRAFFIC_SUCCESSOR_TAKEOVER' && err.requiresManualIntervention === true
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

  // 7. Negative (#764/#127): explicit sole 100% rollback POST vs GET /deployments disagreement -> MUST REJECT
  const postVsGetDisagree = await runRollback({
    healthzGitSha: '7d922cd',
    expectedGitSha: BASE_SHA,
    postBody: {
      success: true,
      result: { id: 'dep-rb-explicit', versions: [{ version_id: PREV_WORKER_VERSION, percentage: 100 }] },
    },
    postGetDeployments: {
      success: true,
      result: {
        deployments: [{
          id: 'dep-rb-still-new',
          versions: [{ version_id: NEW_WORKER_VERSION, percentage: 100 }],
        }],
      },
    },
  })
  assert.equal(postVsGetDisagree.rb.ok, false)
  assert.equal(postVsGetDisagree.rb.restoredVersionId, null)
  assert.ok(postVsGetDisagree.trafficGets >= 2, 'Expected independent GET /deployments even after explicit sole POST')

  // 8. Negative (#764): conflicting rollback POST envelopes -> MUST REJECT
  const conflictingRollback = await runRollback({
    healthzGitSha: '7d922cd',
    expectedGitSha: BASE_SHA,
    postBody: {
      success: true,
      result: {
        versions: [{ version_id: PREV_WORKER_VERSION, percentage: 100 }],
        deployment: {
          versions: [
            { version_id: PREV_WORKER_VERSION, percentage: 50 },
            { version_id: NEW_WORKER_VERSION, percentage: 50 },
          ],
        },
      },
    },
  })
  assert.equal(conflictingRollback.rb.ok, false)
  assert.equal(conflictingRollback.rb.restoredVersionId, null)

  // 9. Negative (#764): missing expectedGitSha + unrelated 40-char 'f'.repeat(40) -> MUST REJECT
  const missingExpected40F = await runRollback({
    healthzGitSha: 'f'.repeat(40),
    expectedGitSha: null,
    failedHeadSha: HEAD_SHA,
  })
  assert.equal(missingExpected40F.rb.ok, false)
  assert.equal(missingExpected40F.rb.postRollbackHealthOk, false)
})

test('#764 regression: isolated helper counterexamples (ambiguous prefix collision, missing expected 40-f, conflicting POST envelopes)', () => {
  const collidingFailed = 'eb5350b' + '1'.repeat(33)
  // Counterexample 1: expected eb5350b, failed and live both eb5350b + 33 ones -> MUST be false
  assert.equal(
    matchesRollbackHealthSha(collidingFailed, { expectedGitSha: 'eb5350b', failedHeadSha: collidingFailed }),
    false
  )
  // Ambiguous abbreviated expected colliding with failed even when live is 7-char eb5350b -> MUST be false
  assert.equal(
    matchesRollbackHealthSha('eb5350b', { expectedGitSha: 'eb5350b', failedHeadSha: collidingFailed }),
    false
  )
  // Counterexample 2: missing expected + unrelated 40 'f' -> MUST be false
  assert.equal(
    matchesRollbackHealthSha('f'.repeat(40), { expectedGitSha: null, failedHeadSha: HEAD_SHA }),
    false
  )
  // Counterexample 3: conflicting envelopes A@100 + A@50/B@50 -> MUST be ambiguous
  const c1 = inspectDeploymentPostResponse({
    success: true,
    result: {
      versions: [{ version_id: PREV_WORKER_VERSION, percentage: 100 }],
      deployment: {
        versions: [
          { version_id: PREV_WORKER_VERSION, percentage: 50 },
          { version_id: NEW_WORKER_VERSION, percentage: 50 },
        ],
      },
    },
  })
  assert.equal(c1.status, 'ambiguous')
  assert.equal(c1.soleActiveVersionId, null)

  // Conflicting envelopes A@100 + B@100 -> MUST be ambiguous
  const c2 = inspectDeploymentPostResponse({
    success: true,
    result: {
      versions: [{ version_id: PREV_WORKER_VERSION, percentage: 100 }],
      deployment: {
        versions: [{ version_id: NEW_WORKER_VERSION, percentage: 100 }],
      },
    },
  })
  assert.equal(c2.status, 'ambiguous')
  assert.equal(c2.soleActiveVersionId, null)
})

test('#764/#127 regression: reconcilePendingIntents pins pre-switch revision durably across restart and rejects unpinned or unrelated 40-char recovery SHAs', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-764-rec-'))
  const dbPath = path.join(tmpDir, 'state.sqlite')
  const makeAdapter = ({ activeVerRef, healthzShaRef, store }) => new CloudflareReleaseAdapter({
    apiBase: 'https://cf.test/client/v4',
    workerOrigin: 'https://worker.test',
    allowedOrigins: ['https://cf.test', 'https://worker.test'],
    stateStore: store,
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
        return new Response(JSON.stringify({
          success: true,
          result: { deployments: [{ id: 'dep-rec', versions: [{ version_id: activeVerRef.current, percentage: 100 }] }] },
        }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (u.endsWith('/deployments') && method === 'POST') {
        activeVerRef.current = PREV_WORKER_VERSION
        return new Response(JSON.stringify({
          success: true,
          result: { id: 'dep-rb-rec', versions: [{ version_id: PREV_WORKER_VERSION, percentage: 100 }] },
        }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      if (u.endsWith('/healthz') && method === 'GET') {
        return new Response(JSON.stringify({ status: 'ok', service: 'rblvnt.agents', gitSha: healthzShaRef.current }), { status: 200, headers: { 'content-type': 'application/json' } })
      }
      throw new Error(`Unexpected fetch: ${method} ${u}`)
    },
  })

  try {
    // 1. Persist pinned pre-switch revision (baseSha + previousGitSha) then close & reopen SQLite
    const store1 = new SqliteReleaseStateStore(dbPath)
    const intentPinned = store1.recordWorkerActivationIntent({
      authorizationId: 'rel_rec_pinned',
      workerName: 'rblvnt-agents',
      uploadedVersionId: NEW_WORKER_VERSION,
      previousVersionId: PREV_WORKER_VERSION,
      headSha: HEAD_SHA,
      baseSha: BASE_SHA,
      previousGitSha: '7d922cd',
      integrationSha: INTEGRATION_SHA,
      fenceToken: 1,
      nowIso: '2027-01-01T16:00:00.000Z',
    })
    store1.close()

    // Negative recovery A: live /healthz returns unrelated 40 'f' -> MUST FAIL CLOSED
    const store2 = new SqliteReleaseStateStore(dbPath)
    try {
      const activeA = { current: NEW_WORKER_VERSION }
      const healthA = { current: 'f'.repeat(40) }
      const cfA = makeAdapter({ activeVerRef: activeA, healthzShaRef: healthA, store: store2 })
      const resA = await cfA.reconcilePendingIntents({ stateStore: store2, fenceToken: 1 })
      assert.equal(resA.length, 1)
      assert.equal(resA[0].intentId, intentPinned.intentId)
      assert.equal(resA[0].rollback.ok, false)
      assert.equal(resA[0].rollback.postRollbackHealthOk, false)
      assert.equal(resA[0].requiresManualIntervention, true)
    } finally {
      store2.close()
    }

    // Positive recovery B: pinned revision matches abbreviated 7-char /healthz '7d922cd' -> SUCCEEDS
    const store3 = new SqliteReleaseStateStore(dbPath)
    try {
      store3.recordWorkerActivationIntent({
        authorizationId: 'rel_rec_pinned_ok',
        workerName: 'rblvnt-agents',
        uploadedVersionId: NEW_WORKER_VERSION,
        previousVersionId: PREV_WORKER_VERSION,
        headSha: HEAD_SHA,
        baseSha: BASE_SHA,
        previousGitSha: '7d922cd',
        integrationSha: INTEGRATION_SHA,
        fenceToken: 2,
        nowIso: '2027-01-01T16:01:00.000Z',
      })
      const activeB = { current: NEW_WORKER_VERSION }
      const healthB = { current: '7d922cd' }
      const cfB = makeAdapter({ activeVerRef: activeB, healthzShaRef: healthB, store: store3 })
      const resB = await cfB.reconcilePendingIntents({ stateStore: store3, fenceToken: 2 })
      assert.equal(resB.length, 1)
      assert.equal(resB[0].rollback.ok, true)
      assert.equal(resB[0].rollback.restoredGitSha, '7d922cd')
      assert.equal(resB[0].requiresManualIntervention, false)
    } finally {
      store3.close()
    }

    // Negative recovery C: legacy/unpinned intent (missing baseSha & previousGitSha) + unrelated 40 'f' -> MUST FAIL CLOSED
    const store4 = new SqliteReleaseStateStore(dbPath)
    try {
      store4.recordWorkerActivationIntent({
        authorizationId: 'rel_rec_unpinned',
        workerName: 'rblvnt-agents',
        uploadedVersionId: NEW_WORKER_VERSION,
        previousVersionId: PREV_WORKER_VERSION,
        headSha: HEAD_SHA,
        integrationSha: INTEGRATION_SHA,
        fenceToken: 3,
        nowIso: '2027-01-01T16:02:00.000Z',
      })
      const activeC = { current: NEW_WORKER_VERSION }
      const healthC = { current: 'f'.repeat(40) }
      const cfC = makeAdapter({ activeVerRef: activeC, healthzShaRef: healthC, store: store4 })
      const resC = await cfC.reconcilePendingIntents({ stateStore: store4, fenceToken: 3 })
      assert.equal(resC.length, 1)
      assert.equal(resC[0].rollback.ok, false)
      assert.equal(resC[0].rollback.postRollbackHealthOk, false)
      assert.equal(resC[0].requiresManualIntervention, true)
    } finally {
      store4.close()
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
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

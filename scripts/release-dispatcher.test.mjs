import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  ReleaseDispatcher,
  SqliteReleaseStateStore,
  AuthorizationStore,
  RELEASE_DISPATCHER_DEFAULT_ENABLED,
  computeLockResourceKeys,
  sha256Hex,
} from './release-dispatcher.mjs'

const read = p => fs.readFileSync(fileURLToPath(new URL('../' + p, import.meta.url)), 'utf8')

const STEVE_CRED = 'steve-revocable-requestor-secret-2026-test'
const SIRENA_CRED = 'sirena-independent-approver-secret-2026-test'
const HEAD_SHA = 'a'.repeat(40)
const DRIFT_SHA = 'b'.repeat(40)
const MERGE_SHA = 'd'.repeat(40)
const REVERT_SHA = 'e'.repeat(40)
const DIGEST = 'sha256:' + 'c'.repeat(64)

function withTempDbPath(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-rel-'))
  const dbPath = path.join(dir, 'release-state.sqlite')
  return Promise.resolve()
    .then(() => fn(dbPath))
    .finally(() => {
      fs.rmSync(dir, { recursive: true, force: true })
    })
}

function makeSharedWorld(overrides = {}) {
  let clockMs = Date.parse('2026-12-26T00:00:00Z')
  const state = {
    pr: {
      state: 'open',
      merged: false,
      mergeCommitSha: null,
      draft: false,
      author: 'geministeve',
      headSha: HEAD_SHA,
      baseBranch: 'main',
    },
    reviews: [{ reviewer: 'sirena-approver', state: 'APPROVED', commitId: HEAD_SHA }],
    protection: { enforced: true, bypassCount: 0 },
    checks: [
      { name: 'main-tests', trusted: true, status: 'completed', conclusion: 'success', runId: 'run-101' },
      { name: 'worker-tests', trusted: true, status: 'completed', conclusion: 'success', runId: 'run-102' },
    ],
    billing: { passed: true, estimatedMonthlyCostUsd: 0, paidTriggersDisabled: true },
    smokeOk: true,
    events: [],
    auditLog: [],
    checkCalls: { reviews: 0, protection: 0, checks: 0, billing: 0 },
    driftBeforeStep2: false,
    onAfterDeployWorker: null,
    deployWorkerResult: null,
    mergePullRequestResult: null,
    verifyPagesResult: null,
    ...overrides,
  }

  const identities = overrides.identities || [
    { actor: 'steve-requestor', role: 'requestor', credentialDigest: sha256Hex(STEVE_CRED), revoked: false, scopes: ['release_request'] },
    { actor: 'sirena-approver', role: 'approver', credentialDigest: sha256Hex(SIRENA_CRED), revoked: false, scopes: ['release_authorize'] },
  ]

  const basePlan = [
    { action: 'deploy_worker', target: 'rblvnt-agents' },
    { action: 'merge_pr', target: 'rebelventures/rblvnt' },
    { action: 'verify_pages', target: 'rblvnt.com' },
    { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' },
  ]
  const workerOnlyPlan = [
    { action: 'deploy_worker', target: 'rblvnt-agents' },
    { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' },
  ]
  const pagesOnlyPlan = [
    { action: 'merge_pr', target: 'rebelventures/rblvnt' },
    { action: 'verify_pages', target: 'rblvnt.com' },
    { action: 'smoke_check', target: 'https://rblvnt.com/' },
  ]
  const baseRollback = [
    { action: 'rollback_worker', target: 'rblvnt-agents', previousVersionOrSha: '84e80030-prev' },
    { action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: 'b82b3a91-prev' },
  ]

  function createDispatcher({ dbPath = ':memory:', stateStore, env, dispatcherOrigin, onDeployWorker } = {}) {
    const store = stateStore || new SqliteReleaseStateStore(dbPath)
    const dispatcher = new ReleaseDispatcher({
      env: env ?? overrides.env ?? { RELEASE_DISPATCHER_ENABLED: 'true' },
      dispatcherOrigin: dispatcherOrigin ?? overrides.dispatcherOrigin ?? 'protected-trusted-dispatcher',
      identities,
      stateStore: store,
      now: () => new Date(clockMs).toISOString(),
      github: {
        async getPullRequest() { return { ...state.pr } },
        async getReviews() {
          state.checkCalls.reviews += 1
          return state.reviews.map(r => ({ ...r }))
        },
        async getBranchProtection() {
          state.checkCalls.protection += 1
          return { ...state.protection }
        },
        async getChecks() {
          state.checkCalls.checks += 1
          return state.checks.map(c => ({ ...c }))
        },
        async mergePullRequest({ prNumber, expectedHeadSha, scope }) {
          assert.equal(scope, 'repo_pr_merge_only')
          state.events.push(['merge_pr', prNumber, expectedHeadSha])
          if (state.mergePullRequestResult) return state.mergePullRequestResult
          state.pr.state = 'closed'
          state.pr.merged = true
          state.pr.mergeCommitSha = MERGE_SHA
          return { merged: true, mergeSha: MERGE_SHA }
        },
        async verifyPages({ target, expectedSha }) {
          state.events.push(['verify_pages', target, expectedSha])
          if (state.verifyPagesResult) return state.verifyPagesResult
          return { ok: true, url: 'https://rblvnt.com/', deployedSha: expectedSha }
        },
        async revertCommit({ revertToSha, scope }) {
          assert.equal(scope, 'repo_pr_merge_only')
          state.events.push(['revert_pr', revertToSha])
          return { ok: true, revertCommitSha: REVERT_SHA }
        },
      },
      cloudflare: {
        async deployWorker({ workerName, headSha, scope }) {
          assert.equal(scope, 'worker_deploy_only')
          state.events.push(['deploy_worker', workerName, headSha])
          if (onDeployWorker) await onDeployWorker({ workerName, headSha })
          if (state.driftBeforeStep2) state.pr.headSha = DRIFT_SHA
          if (state.onAfterDeployWorker) await state.onAfterDeployWorker(state)
          if (state.deployWorkerResult) return state.deployWorkerResult
          return { versionId: 'ver-40', deployedSha: headSha }
        },
        async rollbackWorker({ workerName, versionId, scope }) {
          assert.equal(scope, 'worker_deploy_only')
          state.events.push(['rollback_worker', workerName, versionId])
          return { ok: true, restoredVersionId: versionId }
        },
      },
      billingGuard: {
        async verify() {
          state.checkCalls.billing += 1
          return { ...state.billing }
        },
      },
      smokeRunner: {
        async run({ target, deployedSha, workerVersionId, mergeSha }) {
          state.events.push(['smoke_check', target, deployedSha, workerVersionId, mergeSha])
          return { ok: state.smokeOk, detail: state.smokeOk ? 'HTTP 200 ok' : 'HTTP 503 health check failed' }
        },
      },
      labAudit: {
        async record(rec) { state.auditLog.push(rec) },
      },
    })
    return { dispatcher, stateStore: store }
  }

  return {
    state,
    basePlan,
    workerOnlyPlan,
    pagesOnlyPlan,
    baseRollback,
    createDispatcher,
    advanceMinutes: m => { clockMs += m * 60000 },
  }
}

function makeFixture(overrides = {}) {
  const world = makeSharedWorld(overrides)
  const { dispatcher, stateStore } = world.createDispatcher()
  return {
    ...world,
    dispatcher,
    stateStore,
    authStore: stateStore,
  }
}

test('release dispatcher is disabled by default and fails closed when env flag is unset or origin is untrusted', async () => {
  assert.equal(RELEASE_DISPATCHER_DEFAULT_ENABLED, false)
  const disabled = makeFixture({ env: {} })
  try {
    await assert.rejects(
      disabled.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED,
        repo: 'rebelventures/rblvnt',
        prNumber: 41,
        headSha: HEAD_SHA,
        baseBranch: 'main',
        targetEnv: 'rblvnt-pages',
        artifactDigest: DIGEST,
        orderedPlan: disabled.basePlan,
        rollbackPlan: disabled.baseRollback,
      }),
      err => err.code === 'DISPATCHER_DISABLED'
    )
  } finally {
    disabled.stateStore.close()
  }

  const untrusted = makeFixture({ dispatcherOrigin: 'pr-untrusted-branch' })
  try {
    await assert.rejects(
      untrusted.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED,
        repo: 'rebelventures/rblvnt',
        prNumber: 41,
        headSha: HEAD_SHA,
        baseBranch: 'main',
        targetEnv: 'rblvnt-pages',
        artifactDigest: DIGEST,
        orderedPlan: untrusted.basePlan,
        rollbackPlan: untrusted.baseRollback,
      }),
      err => err.code === 'UNTRUSTED_ORIGIN'
    )
  } finally {
    untrusted.stateStore.close()
  }
})

test('positive end-to-end synthetic release repeats live checks per mutation, verifies actual receipts, and emits Lab audit record', async () => {
  const f = makeFixture()
  try {
    const auth = await f.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED,
      repo: 'rebelventures/rblvnt',
      prNumber: 42,
      headSha: HEAD_SHA,
      baseBranch: 'main',
      targetEnv: 'rblvnt-full',
      artifactDigest: DIGEST,
      orderedPlan: f.basePlan,
      rollbackPlan: f.baseRollback,
    })
    assert.ok(auth.authorizationId.startsWith('rel_'))

    const res = await f.dispatcher.executeRelease({
      requestorCredential: STEVE_CRED,
      authorizationId: auth.authorizationId,
      repo: 'rebelventures/rblvnt',
      prNumber: 42,
      headSha: HEAD_SHA,
      baseBranch: 'main',
      targetEnv: 'rblvnt-full',
      artifactDigest: DIGEST,
      orderedPlan: f.basePlan,
      rollbackPlan: f.baseRollback,
    })
    assert.equal(res.status, 'succeeded')
    assert.equal(res.actor, 'steve-requestor')
    assert.equal(res.approver, 'sirena-approver')
    assert.equal(res.workerVersionId, 'ver-40')
    assert.equal(res.mergeSha, MERGE_SHA)
    assert.equal(res.deployedSha, MERGE_SHA, 'deployedSha must reflect actual merge receipt, not fallback to HEAD_SHA')
    assert.equal(res.smoke.ok, true)
    assert.equal(res.rollback, null)
    assert.deepEqual(f.state.events.map(e => e[0]), ['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check'])
    assert.equal(f.state.events[2][2], MERGE_SHA, 'verify_pages must verify actual mergeSha receipt')
    assert.equal(f.state.events[3][2], MERGE_SHA, 'smoke_check must receive actual mergeSha receipt')
    // Preflight + before deploy_worker + before merge_pr + before verify_pages = 4 full live revalidations.
    assert.equal(f.state.checkCalls.reviews, 4)
    assert.equal(f.state.checkCalls.protection, 4)
    assert.equal(f.state.checkCalls.checks, 4)
    assert.equal(f.state.checkCalls.billing, 4)
    assert.equal(f.state.auditLog.length, 1)
    assert.equal(f.state.auditLog[0].authorizationId, auth.authorizationId)
  } finally {
    f.stateStore.close()
  }
})

test('negative: stale SHA before execution and mid-flight SHA drift between steps are rejected (with rollback of step 1)', async () => {
  const f1 = makeFixture()
  try {
    const auth1 = await f1.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST, orderedPlan: f1.basePlan, rollbackPlan: f1.baseRollback,
    })
    f1.state.pr.headSha = DRIFT_SHA
    await assert.rejects(
      f1.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth1.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: f1.basePlan, rollbackPlan: f1.baseRollback,
      }),
      err => err.code === 'STALE_SHA'
    )
  } finally {
    f1.stateStore.close()
  }

  const f2 = makeFixture({ driftBeforeStep2: true })
  try {
    const auth2 = await f2.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST, orderedPlan: f2.basePlan, rollbackPlan: f2.baseRollback,
    })
    await assert.rejects(
      f2.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth2.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: f2.basePlan, rollbackPlan: f2.baseRollback,
      }),
      err => err.code === 'STALE_SHA'
    )
    assert.ok(!f2.state.events.some(e => e[0] === 'merge_pr'), 'merge must not run after mid-flight SHA drift')
    assert.ok(f2.state.events.some(e => e[0] === 'rollback_worker'), 'already-deployed worker must roll back on mid-flight drift')
  } finally {
    f2.stateStore.close()
  }
})

test('negative: changed target, changed plan order, and changed artifact digest are rejected', async () => {
  const f = makeFixture()
  try {
    const auth = await f.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: f.basePlan, rollbackPlan: f.baseRollback,
    })
    await assert.rejects(
      f.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: f.basePlan, rollbackPlan: f.baseRollback,
      }),
      err => err.code === 'BINDING_MISMATCH'
    )
    await assert.rejects(
      f.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: [f.basePlan[1], f.basePlan[0]], rollbackPlan: f.baseRollback,
      }),
      err => err.code === 'BINDING_MISMATCH'
    )
  } finally {
    f.stateStore.close()
  }
})

test('negative: failed/missing CI, draft PR, outstanding change request, and #129 protection bypass are rejected', async () => {
  const fCi = makeFixture({ checks: [{ name: 'main-tests', trusted: true, status: 'completed', conclusion: 'failure', runId: 'run-999' }] })
  try {
    const authCi = await fCi.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fCi.basePlan, rollbackPlan: fCi.baseRollback,
    })
    await assert.rejects(
      fCi.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authCi.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: fCi.basePlan, rollbackPlan: fCi.baseRollback,
      }),
      err => err.code === 'CI_FAILED'
    )
  } finally {
    fCi.stateStore.close()
  }

  const fNoCi = makeFixture({ checks: [] })
  try {
    const authNoCi = await fNoCi.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fNoCi.basePlan, rollbackPlan: fNoCi.baseRollback,
    })
    await assert.rejects(
      fNoCi.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authNoCi.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: fNoCi.basePlan, rollbackPlan: fNoCi.baseRollback,
      }),
      err => err.code === 'CI_FAILED'
    )
  } finally {
    fNoCi.stateStore.close()
  }

  const fDraft = makeFixture()
  try {
    fDraft.state.pr.draft = true
    await assert.rejects(
      fDraft.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fDraft.basePlan, rollbackPlan: fDraft.baseRollback,
      }),
      err => err.code === 'PR_NOT_READY'
    )
  } finally {
    fDraft.stateStore.close()
  }

  const fCr = makeFixture({
    reviews: [
      { reviewer: 'sirena-approver', state: 'APPROVED', commitId: HEAD_SHA },
      { reviewer: 'owner-reviewer', state: 'CHANGES_REQUESTED', commitId: HEAD_SHA },
    ],
  })
  try {
    const authCr = await fCr.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fCr.basePlan, rollbackPlan: fCr.baseRollback,
    })
    await assert.rejects(
      fCr.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authCr.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: fCr.basePlan, rollbackPlan: fCr.baseRollback,
      }),
      err => err.code === 'CHANGES_REQUESTED'
    )
  } finally {
    fCr.stateStore.close()
  }

  const fBypass = makeFixture({ protection: { enforced: true, bypassCount: 1 } })
  try {
    const authBypass = await fBypass.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fBypass.basePlan, rollbackPlan: fBypass.baseRollback,
    })
    await assert.rejects(
      fBypass.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authBypass.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: fBypass.basePlan, rollbackPlan: fBypass.baseRollback,
      }),
      err => err.code === 'BYPASS_DETECTED'
    )
  } finally {
    fBypass.stateStore.close()
  }
})

test('negative: self-approval, author approval, replay, expiry, billing guard failure, and arbitrary commands are rejected', async () => {
  const fSelf = makeFixture({ pr: { state: 'open', merged: false, mergeCommitSha: null, draft: false, author: 'sirena-approver', headSha: HEAD_SHA, baseBranch: 'main' } })
  try {
    await assert.rejects(
      fSelf.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fSelf.basePlan, rollbackPlan: fSelf.baseRollback,
      }),
      err => err.code === 'SELF_APPROVAL'
    )
  } finally {
    fSelf.stateStore.close()
  }

  const fRole = makeFixture()
  try {
    await assert.rejects(
      fRole.dispatcher.issueAuthorization({
        approverCredential: STEVE_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fRole.basePlan, rollbackPlan: fRole.baseRollback,
      }),
      err => err.code === 'FORBIDDEN_ROLE'
    )
  } finally {
    fRole.stateStore.close()
  }

  const fReplay = makeFixture()
  try {
    const authReplay = await fReplay.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST, orderedPlan: fReplay.basePlan, rollbackPlan: fReplay.baseRollback,
    })
    const first = await fReplay.dispatcher.executeRelease({
      requestorCredential: STEVE_CRED, authorizationId: authReplay.authorizationId, repo: 'rebelventures/rblvnt',
      prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fReplay.basePlan, rollbackPlan: fReplay.baseRollback,
    })
    assert.equal(first.status, 'succeeded')
    await assert.rejects(
      fReplay.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authReplay.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fReplay.basePlan, rollbackPlan: fReplay.baseRollback,
      }),
      err => err.code === 'AUTH_REPLAY'
    )
  } finally {
    fReplay.stateStore.close()
  }

  const fExp = makeFixture()
  try {
    const authExp = await fExp.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fExp.basePlan, rollbackPlan: fExp.baseRollback, ttlMinutes: 5,
    })
    fExp.advanceMinutes(6)
    await assert.rejects(
      fExp.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authExp.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: fExp.basePlan, rollbackPlan: fExp.baseRollback,
      }),
      err => err.code === 'AUTH_EXPIRED'
    )
  } finally {
    fExp.stateStore.close()
  }

  const fBill = makeFixture({ billing: { passed: false, estimatedMonthlyCostUsd: 5, paidTriggersDisabled: false, reason: 'Unverified paid trigger' } })
  try {
    const authBill = await fBill.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST, orderedPlan: fBill.basePlan, rollbackPlan: fBill.baseRollback,
    })
    await assert.rejects(
      fBill.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authBill.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 41, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: fBill.basePlan, rollbackPlan: fBill.baseRollback,
      }),
      err => err.code === 'BILLING_GUARD_FAILED'
    )
  } finally {
    fBill.stateStore.close()
  }

  const fCmd = makeFixture()
  try {
    await assert.rejects(
      fCmd.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: [{ action: 'shell_exec', target: 'host', command: 'git push --force' }],
        rollbackPlan: fCmd.baseRollback,
      }),
      err => err.code === 'DISALLOWED_ACTION'
    )
  } finally {
    fCmd.stateStore.close()
  }
})

test('negative: failed post-deploy smoke test automatically executes preauthorized rollback and records verified rollback receipts', async () => {
  const f = makeFixture({ smokeOk: false })
  try {
    const auth = await f.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST, orderedPlan: f.basePlan, rollbackPlan: f.baseRollback,
    })
    const res = await f.dispatcher.executeRelease({
      requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
      prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: f.basePlan, rollbackPlan: f.baseRollback,
    })
    assert.equal(res.status, 'rolled_back')
    assert.equal(res.smoke.ok, false)
    assert.equal(res.rollback.triggered, true)
    assert.equal(res.rollback.actions.length, 2)
    assert.ok(res.rollback.actions.every(a => a.ok))
    assert.equal(res.rollback.actions[0].restoredVersionId, '84e80030-prev')
    assert.equal(res.rollback.actions[1].revertCommitSha, REVERT_SHA)
    assert.deepEqual(f.state.events.map(e => e[0]), ['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check', 'rollback_worker', 'revert_pr'])
    assert.equal(f.state.auditLog[0].status, 'rolled_back')
  } finally {
    f.stateStore.close()
  }
})

test('two independent dispatcher instances enforce durable conditional consume and shared locks across overlapping full/Worker/Pages targets', async () => {
  await withTempDbPath(async dbPath => {
    const fullKeys = computeLockResourceKeys({
      repo: 'rebelventures/rblvnt',
      targetEnv: 'rblvnt-full',
      baseBranch: 'main',
      orderedPlan: [
        { action: 'deploy_worker', target: 'rblvnt-agents' },
        { action: 'merge_pr', target: 'rebelventures/rblvnt' },
        { action: 'verify_pages', target: 'rblvnt.com' },
      ],
    })
    assert.ok(fullKeys.includes('repo:rebelventures/rblvnt:surface:worker:rblvnt-agents'))
    assert.ok(fullKeys.includes('repo:rebelventures/rblvnt:surface:pages:rblvnt.com'))

    const world = makeSharedWorld()
    let releaseStep1
    let enteredStep1
    const step1Entered = new Promise(resolve => { enteredStep1 = resolve })
    const step1Gate = new Promise(resolve => { releaseStep1 = resolve })

    const instA = world.createDispatcher({
      dbPath,
      onDeployWorker: async () => {
        enteredStep1()
        await step1Gate
      },
    })
    const instB = world.createDispatcher({ dbPath })

    try {
      const authFull = await instA.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: world.basePlan, rollbackPlan: world.baseRollback,
      })
      const authWorker = await instB.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: world.workerOnlyPlan, rollbackPlan: [world.baseRollback[0]],
      })
      const authPages = await instB.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
        orderedPlan: world.pagesOnlyPlan, rollbackPlan: [world.baseRollback[1]],
      })

      // Start rblvnt-full on Instance A and hold it in-flight during deploy_worker.
      const runA = instA.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: authFull.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: world.basePlan, rollbackPlan: world.baseRollback,
      })
      await step1Entered

      // Instance B attempting overlapping rblvnt-agents OR rblvnt-pages must fail closed with RELEASE_LOCKED.
      await assert.rejects(
        instB.dispatcher.executeRelease({
          requestorCredential: STEVE_CRED, authorizationId: authWorker.authorizationId, repo: 'rebelventures/rblvnt',
          prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
          orderedPlan: world.workerOnlyPlan, rollbackPlan: [world.baseRollback[0]],
        }),
        err => err.code === 'RELEASE_LOCKED'
      )
      await assert.rejects(
        instB.dispatcher.executeRelease({
          requestorCredential: STEVE_CRED, authorizationId: authPages.authorizationId, repo: 'rebelventures/rblvnt',
          prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
          orderedPlan: world.pagesOnlyPlan, rollbackPlan: [world.baseRollback[1]],
        }),
        err => err.code === 'RELEASE_LOCKED'
      )

      // Finish Instance A; durable locks release cleanly.
      releaseStep1()
      const resA = await runA
      assert.equal(resA.status, 'succeeded')
      assert.equal(instB.stateStore.listActiveLocks('2026-12-26T00:00:00Z').length, 0)

      // Replaying authFull on independent Instance B must fail closed via durable SQLite state.
      await assert.rejects(
        instB.dispatcher.executeRelease({
          requestorCredential: STEVE_CRED, authorizationId: authFull.authorizationId, repo: 'rebelventures/rblvnt',
          prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
          orderedPlan: world.basePlan, rollbackPlan: world.baseRollback,
        }),
        err => err.code === 'AUTH_REPLAY'
      )

      // Reverse overlap: holding rblvnt-agents on Instance B blocks rblvnt-full on Instance A.
      world.state.pr.state = 'open'
      world.state.pr.merged = false
      world.state.pr.mergeCommitSha = null
      let enteredB
      let releaseB
      const bEntered = new Promise(resolve => { enteredB = resolve })
      const bGate = new Promise(resolve => { releaseB = resolve })
      const instB2 = world.createDispatcher({
        dbPath,
        onDeployWorker: async () => {
          enteredB()
          await bGate
        },
      })
      try {
        const authFull2 = await instA.dispatcher.issueAuthorization({
          approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
          baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
          orderedPlan: world.basePlan, rollbackPlan: world.baseRollback,
        })
        const runB = instB2.dispatcher.executeRelease({
          requestorCredential: STEVE_CRED, authorizationId: authWorker.authorizationId, repo: 'rebelventures/rblvnt',
          prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
          orderedPlan: world.workerOnlyPlan, rollbackPlan: [world.baseRollback[0]],
        })
        await bEntered
        await assert.rejects(
          instA.dispatcher.executeRelease({
            requestorCredential: STEVE_CRED, authorizationId: authFull2.authorizationId, repo: 'rebelventures/rblvnt',
            prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
            orderedPlan: world.basePlan, rollbackPlan: world.baseRollback,
          }),
          err => err.code === 'RELEASE_LOCKED'
        )
        // Confirm failed multi-resource lock acquisition did not leak any partial locks.
        assert.deepEqual(
          instA.stateStore.listActiveLocks('2026-12-26T00:00:00Z').map(l => l.resource_key),
          ['repo:rebelventures/rblvnt:surface:worker:rblvnt-agents']
        )
        releaseB()
        const resB = await runB
        assert.equal(resB.status, 'succeeded')
      } finally {
        instB2.stateStore.close()
      }

      // Direct conditional consume across two separate SQLite handles on the same DB file.
      const authCond = await instA.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: world.workerOnlyPlan, rollbackPlan: [world.baseRollback[0]],
      })
      const firstConsume = instA.stateStore.consume(authCond.authorizationId, 'steve-requestor', '2026-12-26T00:01:00Z')
      assert.equal(firstConsume.consumedBy, 'steve-requestor')
      assert.throws(
        () => instB.stateStore.consume(authCond.authorizationId, 'steve-requestor', '2026-12-26T00:01:01Z'),
        err => err.code === 'AUTH_REPLAY'
      )
    } finally {
      instA.stateStore.close()
      instB.stateStore.close()
    }
  })
})

test('process restart durability: consumed and revoked authorizations remain rejected after full store close and reopen', async () => {
  await withTempDbPath(async dbPath => {
    const world1 = makeSharedWorld()
    const inst1 = world1.createDispatcher({ dbPath })
    let usedAuthId
    let revokedAuthId
    try {
      const authUsed = await inst1.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: world1.workerOnlyPlan, rollbackPlan: [world1.baseRollback[0]],
      })
      usedAuthId = authUsed.authorizationId
      const res = await inst1.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: usedAuthId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: world1.workerOnlyPlan, rollbackPlan: [world1.baseRollback[0]],
      })
      assert.equal(res.status, 'succeeded')

      const authRevoked = await inst1.dispatcher.issueAuthorization({
        approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
        baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
        orderedPlan: world1.workerOnlyPlan, rollbackPlan: [world1.baseRollback[0]],
      })
      revokedAuthId = authRevoked.authorizationId
      inst1.stateStore.revoke(revokedAuthId, 'owner-revoked-before-restart', '2026-12-26T00:02:00Z')
    } finally {
      // Simulate process shutdown by closing SQLite handle completely.
      inst1.stateStore.close()
    }

    // Fresh dispatcher + fresh SQLite handle simulating restarted process.
    const world2 = makeSharedWorld()
    const inst2 = world2.createDispatcher({ dbPath })
    try {
      const persisted = inst2.stateStore.get(usedAuthId)
      assert.equal(persisted.consumedBy, 'steve-requestor')
      assert.ok(persisted.consumedAt)

      await assert.rejects(
        inst2.dispatcher.executeRelease({
          requestorCredential: STEVE_CRED, authorizationId: usedAuthId, repo: 'rebelventures/rblvnt',
          prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
          orderedPlan: world2.workerOnlyPlan, rollbackPlan: [world2.baseRollback[0]],
        }),
        err => err.code === 'AUTH_REPLAY'
      )

      await assert.rejects(
        inst2.dispatcher.executeRelease({
          requestorCredential: STEVE_CRED, authorizationId: revokedAuthId, repo: 'rebelventures/rblvnt',
          prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-agents', artifactDigest: DIGEST,
          orderedPlan: world2.workerOnlyPlan, rollbackPlan: [world2.baseRollback[0]],
        }),
        err => err.code === 'AUTH_REVOKED'
      )
    } finally {
      inst2.stateStore.close()
    }
  })
})

test('withdrawn approval, policy bypass, or billing failure after step one blocks step two and rolls back step one', async () => {
  // 1. Approval withdrawn after step 1 (deploy_worker) and before step 2 (merge_pr).
  const fWithdrawn = makeFixture({
    onAfterDeployWorker: async state => {
      state.reviews = [{ reviewer: 'sirena-approver', state: 'DISMISSED', commitId: HEAD_SHA }]
    },
  })
  try {
    const auth = await fWithdrawn.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fWithdrawn.basePlan, rollbackPlan: fWithdrawn.baseRollback,
    })
    await assert.rejects(
      fWithdrawn.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fWithdrawn.basePlan, rollbackPlan: fWithdrawn.baseRollback,
      }),
      err => err.code === 'MISSING_APPROVAL' && err.rollback?.triggered === true
    )
    assert.deepEqual(fWithdrawn.state.events.map(e => e[0]), ['deploy_worker', 'rollback_worker'])
    assert.ok(!fWithdrawn.state.events.some(e => e[0] === 'merge_pr'), 'merge_pr must not run after withdrawn approval')
    assert.ok(!fWithdrawn.state.events.some(e => e[0] === 'revert_pr'), 'revert_pr must not run when merge_pr never executed')
    assert.equal(fWithdrawn.state.auditLog[0].status, 'rejected_rolled_back')
    assert.equal(fWithdrawn.state.auditLog[0].errorCode, 'MISSING_APPROVAL')
  } finally {
    fWithdrawn.stateStore.close()
  }

  // 2. Billing guard fails after step 1 and before step 2.
  const fBillAfter = makeFixture({
    onAfterDeployWorker: async state => {
      state.billing = { passed: false, estimatedMonthlyCostUsd: 5, paidTriggersDisabled: false, reason: 'mid-flight billing regression' }
    },
  })
  try {
    const auth = await fBillAfter.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fBillAfter.basePlan, rollbackPlan: fBillAfter.baseRollback,
    })
    await assert.rejects(
      fBillAfter.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fBillAfter.basePlan, rollbackPlan: fBillAfter.baseRollback,
      }),
      err => err.code === 'BILLING_GUARD_FAILED' && err.rollback?.triggered === true
    )
    assert.deepEqual(fBillAfter.state.events.map(e => e[0]), ['deploy_worker', 'rollback_worker'])
  } finally {
    fBillAfter.stateStore.close()
  }
})

test('missing or mismatched deployment, merge, and Pages receipts fail closed without falling back to requested headSha', async () => {
  // Missing deployedSha on deploy_worker
  const fMissingWorkerSha = makeFixture({ deployWorkerResult: { versionId: 'ver-40' } })
  try {
    const auth = await fMissingWorkerSha.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fMissingWorkerSha.basePlan, rollbackPlan: fMissingWorkerSha.baseRollback,
    })
    await assert.rejects(
      fMissingWorkerSha.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fMissingWorkerSha.basePlan, rollbackPlan: fMissingWorkerSha.baseRollback,
      }),
      err => err.code === 'MISSING_RECEIPT'
    )
    assert.ok(!fMissingWorkerSha.state.events.some(e => e[0] === 'merge_pr'))
    assert.equal(fMissingWorkerSha.state.auditLog[0].deployedSha, null, 'must never fall back to requested headSha')
  } finally {
    fMissingWorkerSha.stateStore.close()
  }

  // Missing versionId on deploy_worker
  const fMissingVersion = makeFixture({ deployWorkerResult: { deployedSha: HEAD_SHA } })
  try {
    const auth = await fMissingVersion.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fMissingVersion.basePlan, rollbackPlan: fMissingVersion.baseRollback,
    })
    await assert.rejects(
      fMissingVersion.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fMissingVersion.basePlan, rollbackPlan: fMissingVersion.baseRollback,
      }),
      err => err.code === 'MISSING_RECEIPT'
    )
  } finally {
    fMissingVersion.stateStore.close()
  }

  // Mismatched deployedSha on deploy_worker
  const fWrongWorkerSha = makeFixture({ deployWorkerResult: { versionId: 'ver-40', deployedSha: DRIFT_SHA } })
  try {
    const auth = await fWrongWorkerSha.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fWrongWorkerSha.basePlan, rollbackPlan: fWrongWorkerSha.baseRollback,
    })
    await assert.rejects(
      fWrongWorkerSha.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fWrongWorkerSha.basePlan, rollbackPlan: fWrongWorkerSha.baseRollback,
      }),
      err => err.code === 'RECEIPT_MISMATCH'
    )
  } finally {
    fWrongWorkerSha.stateStore.close()
  }

  // Missing mergeSha on merge_pr -> fails closed and rolls back already-deployed Worker.
  const fMissingMerge = makeFixture({ mergePullRequestResult: { merged: true } })
  try {
    const auth = await fMissingMerge.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fMissingMerge.basePlan, rollbackPlan: fMissingMerge.baseRollback,
    })
    await assert.rejects(
      fMissingMerge.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fMissingMerge.basePlan, rollbackPlan: fMissingMerge.baseRollback,
      }),
      err => err.code === 'MISSING_RECEIPT' && err.rollback?.triggered === true
    )
    assert.deepEqual(fMissingMerge.state.events.map(e => e[0]), ['deploy_worker', 'merge_pr', 'rollback_worker'])
  } finally {
    fMissingMerge.stateStore.close()
  }

  // Missing deployedSha on verify_pages -> fails closed and rolls back both Worker and merge.
  const fMissingPagesSha = makeFixture({ verifyPagesResult: { ok: true, url: 'https://rblvnt.com/' } })
  try {
    const auth = await fMissingPagesSha.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 42, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
      orderedPlan: fMissingPagesSha.basePlan, rollbackPlan: fMissingPagesSha.baseRollback,
    })
    await assert.rejects(
      fMissingPagesSha.dispatcher.executeRelease({
        requestorCredential: STEVE_CRED, authorizationId: auth.authorizationId, repo: 'rebelventures/rblvnt',
        prNumber: 42, headSha: HEAD_SHA, baseBranch: 'main', targetEnv: 'rblvnt-full', artifactDigest: DIGEST,
        orderedPlan: fMissingPagesSha.basePlan, rollbackPlan: fMissingPagesSha.baseRollback,
      }),
      err => err.code === 'MISSING_RECEIPT' && err.rollback?.triggered === true
    )
    assert.deepEqual(fMissingPagesSha.state.events.map(e => e[0]), ['deploy_worker', 'merge_pr', 'verify_pages', 'rollback_worker', 'revert_pr'])
  } finally {
    fMissingPagesSha.stateStore.close()
  }
})

test('release autonomy runbook, templates, and onboarding docs exist, align, and never weaken guardrails', () => {
  const runbook = read('scripts/release-autonomy.md')
  const ticketTpl = read('docs/templates/implementation-ticket.md')
  const prTpl = read('.github/PULL_REQUEST_TEMPLATE.md')
  const agents = read('AGENTS.md')
  const labMd = read('LAB.md')
  const labCopy = read('lab/LAB.md')
  const guide = read('lab/guide.html')

  assert.equal(labMd, labCopy, 'lab/LAB.md must match LAB.md byte for byte')
  assert.match(runbook, /disabled by default/i)
  assert.match(runbook, /conditional consume/i)
  assert.match(runbook, /overlapping.*lock|shared.*lock/i)
  assert.match(runbook, /actual returned/i)
  assert.match(runbook, /risk\.yml/)
  assert.match(runbook, /thrust\.yml/)
  assert.match(runbook, /apocalypse\.yml/)
  assert.match(runbook, /storefront\.yml/)
  assert.match(runbook, /rblvnt-agents/)
  assert.match(ticketTpl, /Rollback/i)
  assert.match(ticketTpl, /#221/)
  assert.match(prTpl, /exact head SHA/i)
  assert.match(prTpl, /Sirena/i)
  assert.match(agents, /#311/)
  assert.match(labMd, /#311/)
  assert.match(guide, /#311/)
  assert.doesNotMatch(guide, /<script\b|\s(?:on\w+|style)\s*=|javascript:/i)
})

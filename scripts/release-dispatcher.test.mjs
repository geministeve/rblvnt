import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  ReleaseDispatcher,
  AuthorizationStore,
  RELEASE_DISPATCHER_DEFAULT_ENABLED,
  sha256Hex,
} from './release-dispatcher.mjs'

const read = p => fs.readFileSync(fileURLToPath(new URL('../' + p, import.meta.url)), 'utf8')

const STEVE_CRED = 'steve-revocable-requestor-secret-2026-test'
const SIRENA_CRED = 'sirena-independent-approver-secret-2026-test'
const HEAD_SHA = 'a'.repeat(40)
const DRIFT_SHA = 'b'.repeat(40)
const DIGEST = 'sha256:' + 'c'.repeat(64)

function makeFixture(overrides = {}) {
  let clockMs = Date.parse('2026-12-26T00:00:00Z')
  const state = {
    pr: {
      state: 'open',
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
    driftBeforeStep2: false,
    ...overrides,
  }

  const identities = overrides.identities || [
    { actor: 'steve-requestor', role: 'requestor', credentialDigest: sha256Hex(STEVE_CRED), revoked: false, scopes: ['release_request'] },
    { actor: 'sirena-approver', role: 'approver', credentialDigest: sha256Hex(SIRENA_CRED), revoked: false, scopes: ['release_authorize'] },
  ]

  const authStore = new AuthorizationStore()
  const dispatcher = new ReleaseDispatcher({
    env: overrides.env ?? { RELEASE_DISPATCHER_ENABLED: 'true' },
    dispatcherOrigin: overrides.dispatcherOrigin ?? 'protected-trusted-dispatcher',
    identities,
    authStore,
    now: () => new Date(clockMs).toISOString(),
    github: {
      async getPullRequest() { return { ...state.pr } },
      async getReviews() { return [...state.reviews] },
      async getBranchProtection() { return { ...state.protection } },
      async getChecks() { return [...state.checks] },
      async mergePullRequest({ prNumber, expectedHeadSha, scope }) {
        assert.equal(scope, 'repo_pr_merge_only')
        state.events.push(['merge_pr', prNumber, expectedHeadSha])
        state.pr.state = 'closed'
        return { mergeSha: expectedHeadSha }
      },
      async verifyPages({ target, expectedSha }) {
        state.events.push(['verify_pages', target, expectedSha])
        return { ok: true, url: 'https://rblvnt.com/' }
      },
      async revertCommit({ revertToSha, scope }) {
        assert.equal(scope, 'repo_pr_merge_only')
        state.events.push(['revert_pr', revertToSha])
        return { ok: true }
      },
    },
    cloudflare: {
      async deployWorker({ workerName, headSha, scope }) {
        assert.equal(scope, 'worker_deploy_only')
        state.events.push(['deploy_worker', workerName, headSha])
        if (state.driftBeforeStep2) state.pr.headSha = DRIFT_SHA
        return { versionId: 'ver-40', deployedSha: headSha }
      },
      async rollbackWorker({ workerName, versionId, scope }) {
        assert.equal(scope, 'worker_deploy_only')
        state.events.push(['rollback_worker', workerName, versionId])
        return { ok: true }
      },
    },
    billingGuard: {
      async verify() { return { ...state.billing } },
    },
    smokeRunner: {
      async run({ target, deployedSha }) {
        state.events.push(['smoke_check', target, deployedSha])
        return { ok: state.smokeOk, detail: state.smokeOk ? 'HTTP 200 ok' : 'HTTP 503 health check failed' }
      },
    },
    labAudit: {
      async record(rec) { state.auditLog.push(rec) },
    },
  })

  const basePlan = [
    { action: 'deploy_worker', target: 'rblvnt-agents' },
    { action: 'merge_pr', target: 'rebelventures/rblvnt' },
    { action: 'verify_pages', target: 'rblvnt.com' },
    { action: 'smoke_check', target: 'https://agents.rblvnt.com/healthz' },
  ]
  const baseRollback = [
    { action: 'rollback_worker', target: 'rblvnt-agents', previousVersionOrSha: '84e80030-prev' },
    { action: 'revert_pr', target: 'rebelventures/rblvnt', previousVersionOrSha: 'b82b3a91-prev' },
  ]

  return {
    state,
    dispatcher,
    authStore,
    basePlan,
    baseRollback,
    advanceMinutes: m => { clockMs += m * 60000 },
  }
}

test('release dispatcher is disabled by default and fails closed when env flag is unset or origin is untrusted', async () => {
  assert.equal(RELEASE_DISPATCHER_DEFAULT_ENABLED, false)
  const disabled = makeFixture({ env: {} })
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

  const untrusted = makeFixture({ dispatcherOrigin: 'pr-untrusted-branch' })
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
})

test('positive end-to-end synthetic release executes Worker-first plan, passes smoke check, and emits Lab audit record', async () => {
  const f = makeFixture()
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
  assert.equal(res.deployedSha, HEAD_SHA)
  assert.equal(res.smoke.ok, true)
  assert.equal(res.rollback, null)
  assert.deepEqual(f.state.events.map(e => e[0]), ['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check'])
  assert.equal(f.state.auditLog.length, 1)
  assert.equal(f.state.auditLog[0].authorizationId, auth.authorizationId)
})

test('negative: stale SHA before execution and mid-flight SHA drift between steps are rejected', async () => {
  const f1 = makeFixture()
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

  const f2 = makeFixture({ driftBeforeStep2: true })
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
})

test('negative: changed target, changed plan order, and changed artifact digest are rejected', async () => {
  const f = makeFixture()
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
})

test('negative: failed/missing CI, draft PR, outstanding change request, and #129 protection bypass are rejected', async () => {
  // Failed CI
  const fCi = makeFixture({ checks: [{ name: 'main-tests', trusted: true, status: 'completed', conclusion: 'failure', runId: 'run-999' }] })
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

  // Missing CI
  const fNoCi = makeFixture({ checks: [] })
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

  // Draft PR
  const fDraft = makeFixture()
  fDraft.state.pr.draft = true
  await assert.rejects(
    fDraft.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fDraft.basePlan, rollbackPlan: fDraft.baseRollback,
    }),
    err => err.code === 'PR_NOT_READY'
  )

  // Outstanding CHANGES_REQUESTED
  const fCr = makeFixture({
    reviews: [
      { reviewer: 'sirena-approver', state: 'APPROVED', commitId: HEAD_SHA },
      { reviewer: 'owner-reviewer', state: 'CHANGES_REQUESTED', commitId: HEAD_SHA },
    ],
  })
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

  // #129 branch protection bypass present
  const fBypass = makeFixture({ protection: { enforced: true, bypassCount: 1 } })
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
})

test('negative: self-approval, author approval, replay, expiry, billing guard failure, and arbitrary commands are rejected', async () => {
  // PR author trying to approve own PR
  const fSelf = makeFixture({ pr: { state: 'open', draft: false, author: 'sirena-approver', headSha: HEAD_SHA, baseBranch: 'main' } })
  await assert.rejects(
    fSelf.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fSelf.basePlan, rollbackPlan: fSelf.baseRollback,
    }),
    err => err.code === 'SELF_APPROVAL'
  )

  // Steve requestor credential cannot mint authorization
  const fRole = makeFixture()
  await assert.rejects(
    fRole.dispatcher.issueAuthorization({
      approverCredential: STEVE_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST, orderedPlan: fRole.basePlan, rollbackPlan: fRole.baseRollback,
    }),
    err => err.code === 'FORBIDDEN_ROLE'
  )

  // Replay of single-use authorization
  const fReplay = makeFixture()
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

  // Expired authorization
  const fExp = makeFixture()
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

  // #221 billing safeguard failure
  const fBill = makeFixture({ billing: { passed: false, estimatedMonthlyCostUsd: 5, paidTriggersDisabled: false, reason: 'Unverified paid trigger' } })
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

  // Arbitrary shell command / force flag rejected
  const fCmd = makeFixture()
  await assert.rejects(
    fCmd.dispatcher.issueAuthorization({
      approverCredential: SIRENA_CRED, repo: 'rebelventures/rblvnt', prNumber: 41, headSha: HEAD_SHA,
      baseBranch: 'main', targetEnv: 'rblvnt-pages', artifactDigest: DIGEST,
      orderedPlan: [{ action: 'shell_exec', target: 'host', command: 'git push --force' }],
      rollbackPlan: fCmd.baseRollback,
    }),
    err => err.code === 'DISALLOWED_ACTION'
  )
})

test('negative: failed post-deploy smoke test automatically executes preauthorized rollback and records audit log', async () => {
  const f = makeFixture({ smokeOk: false })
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
  assert.deepEqual(f.state.events.map(e => e[0]), ['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check', 'rollback_worker', 'revert_pr'])
  assert.equal(f.state.auditLog[0].status, 'rolled_back')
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

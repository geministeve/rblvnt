import { createHash, timingSafeEqual } from 'node:crypto'

export const RELEASE_DISPATCHER_DEFAULT_ENABLED = false
export const ALLOWED_STEP_ACTIONS = Object.freeze(['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check'])
export const ALLOWED_ROLLBACK_ACTIONS = Object.freeze(['rollback_worker', 'revert_pr'])
export const ALLOWED_TARGETS = Object.freeze(['rblvnt-agents', 'rblvnt-pages', 'rblvnt-full'])
export const FORBIDDEN_SCOPES = Object.freeze([
  'billing', 'dns', 'repo_admin', 'workflow_write', 'ruleset_write', 'force_push', 'direct_branch_push', 'arbitrary_shell'
])

function check(ok, message, code = 'POLICY_VIOLATION') {
  if (!ok) {
    const err = new Error(message)
    err.code = code
    throw err
  }
}

export function sha256Hex(value) {
  return createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex')
}

function safeDigestEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

function canonicalPlan(plan) {
  check(Array.isArray(plan) && plan.length > 0 && plan.length <= 10, 'orderedPlan must contain 1-10 steps', 'INVALID_PLAN')
  return plan.map((step, idx) => {
    check(step && typeof step === 'object' && !Array.isArray(step), `Step ${idx} must be an object`, 'INVALID_PLAN')
    check(ALLOWED_STEP_ACTIONS.includes(step.action), `Disallowed release action: ${String(step.action)}`, 'DISALLOWED_ACTION')
    check(!step.command && !step.shell && !step.force && !step.bypass, 'Arbitrary commands, force flags, and bypasses are prohibited', 'DISALLOWED_ACTION')
    check(typeof step.target === 'string' && step.target.trim().length > 0, `Step ${idx} requires target`, 'INVALID_PLAN')
    return {
      action: step.action,
      target: step.target.trim(),
      ...(step.requiredCheck ? { requiredCheck: String(step.requiredCheck) } : {})
    }
  })
}

function canonicalRollback(rollbackPlan) {
  check(Array.isArray(rollbackPlan) && rollbackPlan.length > 0 && rollbackPlan.length <= 6, 'Preauthorized rollbackPlan is required', 'INVALID_ROLLBACK')
  return rollbackPlan.map((step, idx) => {
    check(step && typeof step === 'object' && !Array.isArray(step), `Rollback step ${idx} must be an object`, 'INVALID_ROLLBACK')
    check(ALLOWED_ROLLBACK_ACTIONS.includes(step.action), `Disallowed rollback action: ${String(step.action)}`, 'DISALLOWED_ACTION')
    check(!step.command && !step.shell && !step.force && !step.bypass, 'Arbitrary commands, force flags, and bypasses are prohibited in rollback', 'DISALLOWED_ACTION')
    check(typeof step.target === 'string' && step.target.trim().length > 0, `Rollback step ${idx} requires target`, 'INVALID_ROLLBACK')
    check(typeof step.previousVersionOrSha === 'string' && step.previousVersionOrSha.trim().length > 0, `Rollback step ${idx} requires previousVersionOrSha`, 'INVALID_ROLLBACK')
    return {
      action: step.action,
      target: step.target.trim(),
      previousVersionOrSha: step.previousVersionOrSha.trim()
    }
  })
}

export function computeAuthorizationBinding(spec) {
  return sha256Hex({
    repo: spec.repo,
    prNumber: spec.prNumber,
    headSha: spec.headSha,
    baseBranch: spec.baseBranch,
    targetEnv: spec.targetEnv,
    artifactDigest: spec.artifactDigest,
    orderedPlan: spec.orderedPlan,
    rollbackPlan: spec.rollbackPlan
  })
}

export class AuthorizationStore {
  constructor() {
    this._records = new Map()
  }

  save(record) {
    check(!this._records.has(record.authorizationId), 'Duplicate authorizationId', 'DUPLICATE_AUTH')
    this._records.set(record.authorizationId, structuredClone(record))
    return structuredClone(record)
  }

  get(authorizationId) {
    const rec = this._records.get(authorizationId)
    return rec ? structuredClone(rec) : null
  }

  consume(authorizationId, actor, nowIso) {
    const rec = this._records.get(authorizationId)
    check(rec, 'Unknown release authorization', 'AUTH_NOT_FOUND')
    check(!rec.revokedAt, 'Release authorization has been revoked', 'AUTH_REVOKED')
    check(!rec.consumedAt, 'Release authorization has already been used (replay rejected)', 'AUTH_REPLAY')
    check(Date.parse(rec.expiresAt) > Date.parse(nowIso), 'Release authorization has expired', 'AUTH_EXPIRED')
    rec.consumedAt = nowIso
    rec.consumedBy = actor
    return structuredClone(rec)
  }

  revoke(authorizationId, reason, nowIso) {
    const rec = this._records.get(authorizationId)
    check(rec, 'Unknown release authorization', 'AUTH_NOT_FOUND')
    rec.revokedAt = nowIso
    rec.revokeReason = reason || 'revoked'
    return structuredClone(rec)
  }
}

export class ReleaseDispatcher {
  constructor({
    env = {},
    dispatcherOrigin = 'protected-trusted-dispatcher',
    identities,
    authStore = new AuthorizationStore(),
    github,
    cloudflare,
    billingGuard,
    smokeRunner,
    labAudit,
    now = () => new Date().toISOString()
  }) {
    this.env = env
    this.dispatcherOrigin = dispatcherOrigin
    this.identities = identities
    this.authStore = authStore
    this.github = github
    this.cloudflare = cloudflare
    this.billingGuard = billingGuard
    this.smokeRunner = smokeRunner
    this.labAudit = labAudit
    this.now = now
    this._locks = new Set()
  }

  assertEnabled() {
    const enabled = this.env.RELEASE_DISPATCHER_ENABLED === 'true'
    check(enabled, 'Release dispatcher is disabled by default (set RELEASE_DISPATCHER_ENABLED=true only after independent Sirena review and Owner activation).', 'DISPATCHER_DISABLED')
    check(this.dispatcherOrigin === 'protected-trusted-dispatcher', 'Untrusted dispatcher origin: execution must occur inside protected trusted infrastructure outside submitted PR code.', 'UNTRUSTED_ORIGIN')
  }

  authenticateActor(credential, expectedRole) {
    check(typeof credential === 'string' && credential.length >= 24, 'Valid actor credential required', 'AUTH_FAILED')
    const digest = sha256Hex(credential)
    const entry = this.identities.find(id => safeDigestEqual(id.credentialDigest, digest))
    check(entry, 'Unknown or invalid actor credential', 'AUTH_FAILED')
    check(!entry.revoked, `Actor identity ${entry.actor} has been revoked`, 'ACTOR_REVOKED')
    check(entry.role === expectedRole, `Role mismatch: expected ${expectedRole}, got ${entry.role}`, 'FORBIDDEN_ROLE')
    for (const scope of entry.scopes || []) {
      check(!FORBIDDEN_SCOPES.includes(scope), `Forbidden broad scope granted to ${entry.actor}: ${scope}`, 'EXCESSIVE_PRIVILEGE')
    }
    return { actor: entry.actor, role: entry.role, digest }
  }

  /**
   * Independent approver (Sirena) issues a single-use, expiring authorization
   * bound to exact repo, PR, head SHA, base branch, target, artifact digest, ordered plan, and rollback plan.
   */
  async issueAuthorization({
    approverCredential,
    repo,
    prNumber,
    headSha,
    baseBranch,
    targetEnv,
    artifactDigest,
    orderedPlan,
    rollbackPlan,
    ttlMinutes = 30
  }) {
    this.assertEnabled()
    const approver = this.authenticateActor(approverCredential, 'approver')
    check(repo === 'rebelventures/rblvnt', 'Repository outside allowlist (rebelventures/rblvnt only)', 'INVALID_REPO')
    check(Number.isInteger(prNumber) && prNumber > 0, 'Valid PR number required', 'INVALID_PR')
    check(/^[0-9a-f]{40}$/.test(headSha || ''), 'Full 40-character headSha required', 'INVALID_SHA')
    check(['main', 'rblvnt.agents'].includes(baseBranch), 'Base branch must be main or rblvnt.agents', 'INVALID_BASE')
    check(ALLOWED_TARGETS.includes(targetEnv), `Invalid targetEnv: ${String(targetEnv)}`, 'INVALID_TARGET')
    check(/^sha256:[0-9a-f]{64}$/.test(artifactDigest || ''), 'artifactDigest must be sha256:<64 hex>', 'INVALID_DIGEST')
    check(Number.isInteger(ttlMinutes) && ttlMinutes >= 1 && ttlMinutes <= 240, 'ttlMinutes must be 1-240', 'INVALID_TTL')

    const plan = canonicalPlan(orderedPlan)
    const rollback = canonicalRollback(rollbackPlan)

    // Worker-first ordering check whenever both deploy_worker and merge_pr/verify_pages appear in one plan.
    const workerIdx = plan.findIndex(s => s.action === 'deploy_worker')
    const pagesIdx = plan.findIndex(s => s.action === 'verify_pages')
    if (workerIdx >= 0 && pagesIdx >= 0) {
      check(workerIdx < pagesIdx, 'Worker-first deployment ordering required (deploy_worker must precede verify_pages)', 'INVALID_ORDER')
    }

    // Verify PR authorship immediately so PR author can never mint self-authorization.
    const pr = await this.github.getPullRequest({ repo, prNumber })
    check(pr && pr.state === 'open' && !pr.draft, 'PR must be open and non-draft before authorization', 'PR_NOT_READY')
    check(pr.headSha === headSha, 'PR head SHA does not match requested authorization SHA', 'STALE_SHA')
    check(pr.baseBranch === baseBranch, 'PR base branch mismatch', 'BASE_MISMATCH')
    check(pr.author !== approver.actor, 'Self-approval prohibited: PR author cannot issue release authorization', 'SELF_APPROVAL')

    const issuedAt = this.now()
    const expiresAt = new Date(Date.parse(issuedAt) + ttlMinutes * 60000).toISOString()
    const authorizationId = 'rel_' + sha256Hex(`${repo}:${prNumber}:${headSha}:${issuedAt}:${Math.random()}`).slice(0, 24)
    const spec = {
      authorizationId,
      repo,
      prNumber,
      headSha,
      baseBranch,
      targetEnv,
      artifactDigest,
      orderedPlan: plan,
      rollbackPlan: rollback,
      issuer: approver.actor,
      issuerDigest: approver.digest,
      issuedAt,
      expiresAt,
      consumedAt: null,
      consumedBy: null,
      revokedAt: null
    }
    spec.bindingDigest = computeAuthorizationBinding(spec)
    return this.authStore.save(spec)
  }

  async _verifyLivePreconditions(auth, request, requestor) {
    const pr = await this.github.getPullRequest({ repo: auth.repo, prNumber: auth.prNumber })
    check(pr && pr.state === 'open', 'PR is no longer open', 'PR_NOT_OPEN')
    check(!pr.draft, 'Draft PRs cannot be released', 'PR_DRAFT')
    check(pr.headSha === auth.headSha, `Head SHA drift detected (expected ${auth.headSha}, live ${pr.headSha})`, 'STALE_SHA')
    check(pr.baseBranch === auth.baseBranch, 'Base branch drift detected', 'BASE_MISMATCH')
    check(pr.author !== auth.issuer, 'Self-approval prohibited: PR author cannot approve own release', 'SELF_APPROVAL')
    check(requestor.actor !== auth.issuer, 'Requestor and approver must be independent identities', 'SELF_APPROVAL')
    check(!safeDigestEqual(requestor.digest, auth.issuerDigest), 'Shared credentials between requestor and approver are prohibited', 'SHARED_CREDENTIAL')

    // Independent exact-head approval and zero outstanding change requests.
    const reviews = await this.github.getReviews({ repo: auth.repo, prNumber: auth.prNumber })
    const latestByReviewer = new Map()
    for (const r of reviews || []) latestByReviewer.set(r.reviewer, r)
    const outstandingChanges = [...latestByReviewer.values()].filter(r => r.state === 'CHANGES_REQUESTED')
    check(outstandingChanges.length === 0, 'Outstanding CHANGES_REQUESTED review blocks release', 'CHANGES_REQUESTED')
    const approverReview = latestByReviewer.get(auth.issuer)
    check(
      approverReview && approverReview.state === 'APPROVED' && approverReview.commitId === auth.headSha,
      'Independent exact-head approval on current headSha required',
      'MISSING_APPROVAL'
    )

    // #129 enforced branch protections with zero bypasses.
    const protection = await this.github.getBranchProtection({ repo: auth.repo, branch: auth.baseBranch })
    check(protection && protection.enforced === true, 'Branch protection (#129) must be enforced', 'UNPROTECTED_BRANCH')
    check((protection.bypassCount ?? 1) === 0, 'Branch protection bypasses are prohibited (#129)', 'BYPASS_DETECTED')

    // Required trusted CI checks on intended integration commit.
    const requiredChecks = auth.baseBranch === 'rblvnt.agents' ? ['worker-tests'] : ['main-tests']
    const checks = await this.github.getChecks({ repo: auth.repo, sha: auth.headSha })
    const checkSummary = []
    for (const name of requiredChecks) {
      const found = (checks || []).find(c => c.name === name && c.trusted === true)
      check(found && found.status === 'completed' && found.conclusion === 'success', `Required trusted CI check not green: ${name}`, 'CI_FAILED')
      checkSummary.push({ name: found.name, conclusion: found.conclusion, runId: found.runId })
    }

    // #221 fail-closed zero-cost billing guard.
    const billing = await this.billingGuard.verify({ repo: auth.repo, headSha: auth.headSha, targetEnv: auth.targetEnv })
    check(
      billing && billing.passed === true && billing.estimatedMonthlyCostUsd === 0 && billing.paidTriggersDisabled === true,
      `Billing safeguard (#221) failed closed: ${billing?.reason || 'unverified zero-cost state'}`,
      'BILLING_GUARD_FAILED'
    )

    // Verify requested execution parameters match exact cryptographically bound authorization.
    const requestedPlan = canonicalPlan(request.orderedPlan)
    const requestedRollback = canonicalRollback(request.rollbackPlan)
    const requestedBinding = computeAuthorizationBinding({
      repo: request.repo,
      prNumber: request.prNumber,
      headSha: request.headSha,
      baseBranch: request.baseBranch,
      targetEnv: request.targetEnv,
      artifactDigest: request.artifactDigest,
      orderedPlan: requestedPlan,
      rollbackPlan: requestedRollback
    })
    check(safeDigestEqual(requestedBinding, auth.bindingDigest), 'Request parameters drifted from authorized binding (target, plan, SHA, artifact, or rollback mismatch)', 'BINDING_MISMATCH')
    check(Date.parse(auth.expiresAt) > Date.parse(this.now()), 'Release authorization expired during verification', 'AUTH_EXPIRED')

    return { pr, checkSummary, billing }
  }

  /**
   * Steve requests execution using his revocable requestor identity.
   * Dispatcher validates everything, serializes execution, consumes single-use auth,
   * rechecks immediately before each step, runs smoke checks, executes preauthorized
   * rollback on smoke failure, and emits a structured Lab Notes audit record.
   */
  async executeRelease(request) {
    this.assertEnabled()
    const requestor = this.authenticateActor(request.requestorCredential, 'requestor')
    const auth = this.authStore.get(request.authorizationId)
    check(auth, 'Unknown release authorization', 'AUTH_NOT_FOUND')
    check(!auth.revokedAt, 'Release authorization has been revoked', 'AUTH_REVOKED')
    check(!auth.consumedAt, 'Release authorization has already been used (replay rejected)', 'AUTH_REPLAY')
    check(Date.parse(auth.expiresAt) > Date.parse(this.now()), 'Release authorization has expired', 'AUTH_EXPIRED')

    const lockKey = `${auth.repo}:${auth.targetEnv}`
    check(!this._locks.has(lockKey), `Concurrent release already in progress for ${lockKey}`, 'RELEASE_LOCKED')
    this._locks.add(lockKey)

    const stepResults = []
    let deployedSha = null
    let smokeResult = null
    let rollbackResult = null
    let checks = []
    let finalStatus = 'failed'

    try {
      const pre = await this._verifyLivePreconditions(auth, request, requestor)
      checks = pre.checkSummary

      // Atomically consume single-use authorization before executing any mutating operation.
      this.authStore.consume(auth.authorizationId, requestor.actor, this.now())

      for (const step of auth.orderedPlan) {
        // Recheck live PR SHA and authorization validity immediately before EVERY step.
        if (step.action !== 'smoke_check') {
          const livePr = await this.github.getPullRequest({ repo: auth.repo, prNumber: auth.prNumber })
          const allowMergedAfterMerge = step.action === 'verify_pages' && stepResults.some(s => s.action === 'merge_pr' && s.ok)
          if (!allowMergedAfterMerge) {
            check(livePr && livePr.state === 'open' && !livePr.draft, 'PR state changed before step execution', 'DRIFT_DETECTED')
            check(livePr.headSha === auth.headSha, `Mid-flight SHA drift before ${step.action}`, 'STALE_SHA')
          }
          check(Date.parse(auth.expiresAt) > Date.parse(this.now()), `Authorization expired before ${step.action}`, 'AUTH_EXPIRED')
        }

        if (step.action === 'deploy_worker') {
          // Separately scoped, short-lived Worker-only deploy capability inside trusted execution only.
          const scoped = await this.cloudflare.deployWorker({
            workerName: step.target,
            headSha: auth.headSha,
            artifactDigest: auth.artifactDigest,
            scope: 'worker_deploy_only'
          })
          deployedSha = scoped.deployedSha || auth.headSha
          stepResults.push({ action: step.action, target: step.target, ok: true, versionId: scoped.versionId, deployedSha })
        } else if (step.action === 'merge_pr') {
          // Short-lived repo-specific merge authority inside trusted execution only.
          const merged = await this.github.mergePullRequest({
            repo: auth.repo,
            prNumber: auth.prNumber,
            expectedHeadSha: auth.headSha,
            scope: 'repo_pr_merge_only'
          })
          deployedSha = merged.mergeSha || auth.headSha
          stepResults.push({ action: step.action, target: step.target, ok: true, mergeSha: deployedSha })
        } else if (step.action === 'verify_pages') {
          const verified = await this.github.verifyPages({ repo: auth.repo, target: step.target, expectedSha: deployedSha || auth.headSha })
          check(verified && verified.ok, 'GitHub Pages publication verification failed', 'PAGES_VERIFY_FAILED')
          stepResults.push({ action: step.action, target: step.target, ok: true, url: verified.url })
        } else if (step.action === 'smoke_check') {
          smokeResult = await this.smokeRunner.run({ target: step.target, deployedSha: deployedSha || auth.headSha })
          stepResults.push({ action: step.action, target: step.target, ok: Boolean(smokeResult?.ok), detail: smokeResult?.detail || '' })
          if (!smokeResult?.ok) {
            rollbackResult = await this._executeRollback(auth)
            finalStatus = 'rolled_back'
            break
          }
        }
      }

      if (finalStatus !== 'rolled_back') finalStatus = 'succeeded'

      const auditRecord = {
        actor: requestor.actor,
        approver: auth.issuer,
        authorizationId: auth.authorizationId,
        repo: auth.repo,
        prNumber: auth.prNumber,
        headSha: auth.headSha,
        deployedSha,
        targetEnv: auth.targetEnv,
        checks,
        steps: stepResults,
        smoke: smokeResult,
        rollback: rollbackResult,
        status: finalStatus,
        timestamp: this.now()
      }
      if (this.labAudit) await this.labAudit.record(auditRecord)
      return auditRecord
    } catch (err) {
      if (this.labAudit) {
        await this.labAudit.record({
          actor: requestor.actor,
          approver: auth.issuer,
          authorizationId: auth.authorizationId,
          repo: auth.repo,
          prNumber: auth.prNumber,
          headSha: auth.headSha,
          deployedSha,
          targetEnv: auth.targetEnv,
          checks,
          steps: stepResults,
          smoke: smokeResult,
          rollback: rollbackResult,
          status: 'rejected',
          errorCode: err.code || 'ERROR',
          error: err.message,
          timestamp: this.now()
        })
      }
      throw err
    } finally {
      this._locks.delete(lockKey)
    }
  }

  async _executeRollback(auth) {
    const actions = []
    for (const rb of auth.rollbackPlan) {
      if (rb.action === 'rollback_worker') {
        const res = await this.cloudflare.rollbackWorker({
          workerName: rb.target,
          versionId: rb.previousVersionOrSha,
          scope: 'worker_deploy_only'
        })
        actions.push({ action: rb.action, target: rb.target, restored: rb.previousVersionOrSha, ok: Boolean(res?.ok) })
      } else if (rb.action === 'revert_pr') {
        const res = await this.github.revertCommit({
          repo: auth.repo,
          baseBranch: auth.baseBranch,
          revertToSha: rb.previousVersionOrSha,
          scope: 'repo_pr_merge_only'
        })
        actions.push({ action: rb.action, target: rb.target, restored: rb.previousVersionOrSha, ok: Boolean(res?.ok) })
      }
    }
    return { triggered: true, reason: 'smoke_check_failed', actions }
  }
}

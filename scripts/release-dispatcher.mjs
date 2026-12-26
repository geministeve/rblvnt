import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

export const RELEASE_DISPATCHER_DEFAULT_ENABLED = false
export const ALLOWED_STEP_ACTIONS = Object.freeze(['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check'])
export const ALLOWED_ROLLBACK_ACTIONS = Object.freeze(['rollback_worker', 'revert_pr'])
export const ALLOWED_TARGETS = Object.freeze(['rblvnt-agents', 'rblvnt-pages', 'rblvnt-full'])
export const FORBIDDEN_SCOPES = Object.freeze([
  'billing', 'dns', 'repo_admin', 'workflow_write', 'ruleset_write', 'force_push', 'direct_branch_push', 'arbitrary_shell'
])

const SHA40_RE = /^[0-9a-f]{40}$/
const RECEIPT_ID_RE = /^[A-Za-z0-9._:-]{4,128}$/
const DEFAULT_LOCK_LEASE_MS = 15 * 60 * 1000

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

/**
 * Computes canonical sorted lock resource keys so overlapping full, Worker, and Pages
 * releases serialize mutually across all independent dispatcher instances and processes.
 */
export function computeLockResourceKeys({ repo, targetEnv, baseBranch, orderedPlan = [] }) {
  const keys = new Set()
  if (targetEnv === 'rblvnt-agents' || targetEnv === 'rblvnt-full') {
    keys.add(`repo:${repo}:surface:worker:rblvnt-agents`)
  }
  if (targetEnv === 'rblvnt-pages' || targetEnv === 'rblvnt-full') {
    keys.add(`repo:${repo}:surface:pages:rblvnt.com`)
  }
  for (const step of orderedPlan) {
    if (step.action === 'deploy_worker') {
      keys.add(`repo:${repo}:surface:worker:${step.target}`)
    } else if (step.action === 'verify_pages') {
      keys.add(`repo:${repo}:surface:pages:${step.target}`)
    } else if (step.action === 'merge_pr') {
      keys.add(`repo:${repo}:branch:${baseBranch}`)
      if (baseBranch === 'main') keys.add(`repo:${repo}:surface:pages:rblvnt.com`)
      if (baseBranch === 'rblvnt.agents') keys.add(`repo:${repo}:surface:worker:rblvnt-agents`)
    }
  }
  return [...keys].sort()
}

function rowToAuthorization(row) {
  if (!row) return null
  return {
    authorizationId: row.authorization_id,
    repo: row.repo,
    prNumber: row.pr_number,
    headSha: row.head_sha,
    baseBranch: row.base_branch,
    targetEnv: row.target_env,
    artifactDigest: row.artifact_digest,
    orderedPlan: JSON.parse(row.ordered_plan_json),
    rollbackPlan: JSON.parse(row.rollback_plan_json),
    bindingDigest: row.binding_digest,
    issuer: row.issuer,
    issuerDigest: row.issuer_digest,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at || null,
    consumedBy: row.consumed_by || null,
    revokedAt: row.revoked_at || null,
    revokeReason: row.revoke_reason || null
  }
}

/**
 * Durable SQLite-backed state store for single-use authorizations and shared cross-target locks.
 * Enforces atomic conditional consume and multi-resource locking across independent dispatcher
 * instances and process restarts via SQLite BEGIN IMMEDIATE transactions.
 */
export class SqliteReleaseStateStore {
  constructor(dbPath = ':memory:') {
    this.dbPath = dbPath
    this.db = new DatabaseSync(dbPath)
    this._closed = false
    if (dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;')
    }
    this.db.exec('PRAGMA busy_timeout = 5000;')
    this.db.exec('PRAGMA synchronous = NORMAL;')
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS release_authorizations (
        authorization_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        head_sha TEXT NOT NULL,
        base_branch TEXT NOT NULL,
        target_env TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        ordered_plan_json TEXT NOT NULL,
        rollback_plan_json TEXT NOT NULL,
        binding_digest TEXT NOT NULL,
        issuer TEXT NOT NULL,
        issuer_digest TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        consumed_at TEXT,
        consumed_by TEXT,
        revoked_at TEXT,
        revoke_reason TEXT
      );
      CREATE TABLE IF NOT EXISTS release_locks (
        resource_key TEXT PRIMARY KEY,
        lock_token TEXT NOT NULL,
        authorization_id TEXT NOT NULL,
        owner_actor TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
    `)
  }

  _tx(fn) {
    check(!this._closed, 'Release state store is closed', 'STORE_CLOSED')
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const result = fn()
      this.db.exec('COMMIT')
      return result
    } catch (err) {
      try { this.db.exec('ROLLBACK') } catch {}
      throw err
    }
  }

  save(record) {
    const expiresAtMs = Date.parse(record.expiresAt)
    check(Number.isFinite(expiresAtMs), 'Invalid expiresAt timestamp', 'INVALID_TTL')
    return this._tx(() => {
      const existing = this.db
        .prepare('SELECT authorization_id FROM release_authorizations WHERE authorization_id = ?')
        .get(record.authorizationId)
      check(!existing, 'Duplicate authorizationId', 'DUPLICATE_AUTH')
      this.db.prepare(`
        INSERT INTO release_authorizations (
          authorization_id, repo, pr_number, head_sha, base_branch, target_env,
          artifact_digest, ordered_plan_json, rollback_plan_json, binding_digest,
          issuer, issuer_digest, issued_at, expires_at, expires_at_ms,
          consumed_at, consumed_by, revoked_at, revoke_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        record.authorizationId,
        record.repo,
        record.prNumber,
        record.headSha,
        record.baseBranch,
        record.targetEnv,
        record.artifactDigest,
        JSON.stringify(record.orderedPlan),
        JSON.stringify(record.rollbackPlan),
        record.bindingDigest,
        record.issuer,
        record.issuerDigest,
        record.issuedAt,
        record.expiresAt,
        expiresAtMs,
        record.consumedAt ?? null,
        record.consumedBy ?? null,
        record.revokedAt ?? null,
        record.revokeReason ?? null
      )
      return rowToAuthorization(
        this.db.prepare('SELECT * FROM release_authorizations WHERE authorization_id = ?').get(record.authorizationId)
      )
    })
  }

  get(authorizationId) {
    check(!this._closed, 'Release state store is closed', 'STORE_CLOSED')
    if (typeof authorizationId !== 'string' || !authorizationId) return null
    const row = this.db
      .prepare('SELECT * FROM release_authorizations WHERE authorization_id = ?')
      .get(authorizationId)
    return rowToAuthorization(row)
  }

  /**
   * Atomically consumes a single-use authorization using a conditional UPDATE inside
   * a SQLite IMMEDIATE transaction so at most one instance/process can ever consume it.
   */
  consume(authorizationId, actor, nowIso) {
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid consumption timestamp', 'INVALID_TIME')
    return this._tx(() => {
      const res = this.db.prepare(`
        UPDATE release_authorizations
        SET consumed_at = ?, consumed_by = ?
        WHERE authorization_id = ?
          AND consumed_at IS NULL
          AND revoked_at IS NULL
          AND expires_at_ms > ?
      `).run(nowIso, actor, authorizationId, nowMs)

      if (Number(res.changes) === 1) {
        return rowToAuthorization(
          this.db.prepare('SELECT * FROM release_authorizations WHERE authorization_id = ?').get(authorizationId)
        )
      }

      const row = this.db
        .prepare('SELECT * FROM release_authorizations WHERE authorization_id = ?')
        .get(authorizationId)
      check(row, 'Unknown release authorization', 'AUTH_NOT_FOUND')
      check(!row.revoked_at, 'Release authorization has been revoked', 'AUTH_REVOKED')
      check(!row.consumed_at, 'Release authorization has already been used (replay rejected)', 'AUTH_REPLAY')
      check(row.expires_at_ms > nowMs, 'Release authorization has expired', 'AUTH_EXPIRED')
      check(false, 'Conditional authorization consume failed', 'AUTH_CONSUME_FAILED')
    })
  }

  revoke(authorizationId, reason, nowIso) {
    return this._tx(() => {
      const res = this.db.prepare(`
        UPDATE release_authorizations
        SET revoked_at = ?, revoke_reason = ?
        WHERE authorization_id = ?
      `).run(nowIso, reason || 'revoked', authorizationId)
      check(Number(res.changes) === 1, 'Unknown release authorization', 'AUTH_NOT_FOUND')
      return rowToAuthorization(
        this.db.prepare('SELECT * FROM release_authorizations WHERE authorization_id = ?').get(authorizationId)
      )
    })
  }

  /**
   * Atomically acquires all overlapping resource locks in sorted order inside a single
   * SQLite IMMEDIATE transaction. Fails closed without partial lock acquisition if any
   * overlapping resource is currently leased.
   */
  acquireLocks({ resourceKeys, authorizationId, ownerActor, nowIso, leaseMs = DEFAULT_LOCK_LEASE_MS }) {
    const sortedKeys = [...new Set(resourceKeys)].sort()
    check(sortedKeys.length > 0, 'At least one lock resource key is required', 'INVALID_LOCK')
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid lock timestamp', 'INVALID_TIME')
    const expiresAtMs = nowMs + leaseMs
    const lockToken = 'lock_' + randomBytes(16).toString('hex')

    return this._tx(() => {
      this.db.prepare('DELETE FROM release_locks WHERE expires_at_ms <= ?').run(nowMs)

      const selectLock = this.db.prepare('SELECT resource_key, authorization_id, owner_actor FROM release_locks WHERE resource_key = ?')
      for (const key of sortedKeys) {
        const holder = selectLock.get(key)
        if (holder) {
          check(
            false,
            `Concurrent release already in progress for ${key} (held by ${holder.authorization_id})`,
            'RELEASE_LOCKED'
          )
        }
      }

      const insertLock = this.db.prepare(`
        INSERT INTO release_locks (resource_key, lock_token, authorization_id, owner_actor, acquired_at, expires_at_ms)
        VALUES (?, ?, ?, ?, ?, ?)
      `)
      for (const key of sortedKeys) {
        insertLock.run(key, lockToken, authorizationId, ownerActor, nowIso, expiresAtMs)
      }
      return { lockToken, resourceKeys: sortedKeys, expiresAtMs }
    })
  }

  releaseLocks(lockToken) {
    if (!lockToken || this._closed) return 0
    return this._tx(() => {
      const res = this.db.prepare('DELETE FROM release_locks WHERE lock_token = ?').run(lockToken)
      return Number(res.changes)
    })
  }

  listActiveLocks(nowIso) {
    check(!this._closed, 'Release state store is closed', 'STORE_CLOSED')
    const nowMs = Date.parse(nowIso)
    return this.db
      .prepare('SELECT resource_key, lock_token, authorization_id, owner_actor, acquired_at, expires_at_ms FROM release_locks WHERE expires_at_ms > ? ORDER BY resource_key')
      .all(nowMs)
  }

  close() {
    if (!this._closed) {
      this._closed = true
      this.db.close()
    }
  }
}

export class AuthorizationStore extends SqliteReleaseStateStore {}

export class ReleaseDispatcher {
  constructor({
    env = {},
    dispatcherOrigin = 'protected-trusted-dispatcher',
    identities,
    dbPath,
    stateStore,
    authStore,
    github,
    cloudflare,
    billingGuard,
    smokeRunner,
    labAudit,
    lockLeaseMs = DEFAULT_LOCK_LEASE_MS,
    now = () => new Date().toISOString()
  }) {
    this.env = env
    this.dispatcherOrigin = dispatcherOrigin
    this.identities = identities
    this.stateStore = stateStore || authStore || new SqliteReleaseStateStore(dbPath || ':memory:')
    this.authStore = this.stateStore
    this._ownsStateStore = !(stateStore || authStore)
    this.github = github
    this.cloudflare = cloudflare
    this.billingGuard = billingGuard
    this.smokeRunner = smokeRunner
    this.labAudit = labAudit
    this.lockLeaseMs = lockLeaseMs
    this.now = now
  }

  close() {
    if (this._ownsStateStore && typeof this.stateStore.close === 'function') {
      this.stateStore.close()
    }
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
   * Independent approver (Sirena) issues a durable, single-use, expiring authorization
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
    check(SHA40_RE.test(headSha || ''), 'Full 40-character headSha required', 'INVALID_SHA')
    check(['main', 'rblvnt.agents'].includes(baseBranch), 'Base branch must be main or rblvnt.agents', 'INVALID_BASE')
    check(ALLOWED_TARGETS.includes(targetEnv), `Invalid targetEnv: ${String(targetEnv)}`, 'INVALID_TARGET')
    check(/^sha256:[0-9a-f]{64}$/.test(artifactDigest || ''), 'artifactDigest must be sha256:<64 hex>', 'INVALID_DIGEST')
    check(Number.isInteger(ttlMinutes) && ttlMinutes >= 1 && ttlMinutes <= 240, 'ttlMinutes must be 1-240', 'INVALID_TTL')

    const plan = canonicalPlan(orderedPlan)
    const rollback = canonicalRollback(rollbackPlan)

    const workerIdx = plan.findIndex(s => s.action === 'deploy_worker')
    const pagesIdx = plan.findIndex(s => s.action === 'verify_pages')
    if (workerIdx >= 0 && pagesIdx >= 0) {
      check(workerIdx < pagesIdx, 'Worker-first deployment ordering required (deploy_worker must precede verify_pages)', 'INVALID_ORDER')
    }

    const pr = await this.github.getPullRequest({ repo, prNumber })
    check(pr && pr.state === 'open' && !pr.draft, 'PR must be open and non-draft before authorization', 'PR_NOT_READY')
    check(pr.headSha === headSha, 'PR head SHA does not match requested authorization SHA', 'STALE_SHA')
    check(pr.baseBranch === baseBranch, 'PR base branch mismatch', 'BASE_MISMATCH')
    check(pr.author !== approver.actor, 'Self-approval prohibited: PR author cannot issue release authorization', 'SELF_APPROVAL')

    const issuedAt = this.now()
    const expiresAt = new Date(Date.parse(issuedAt) + ttlMinutes * 60000).toISOString()
    const authorizationId = 'rel_' + randomBytes(12).toString('hex')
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
      revokedAt: null,
      revokeReason: null
    }
    spec.bindingDigest = computeAuthorizationBinding(spec)
    return this.stateStore.save(spec)
  }

  /**
   * Repeats FULL live revalidation of durable authorization state, PR state/SHA/base
   * (accounting for expected post-merge transitions), independent exact-head approval,
   * #129 zero-bypass branch protections, required trusted CI checks, #221 zero-cost
   * billing guard, and cryptographic request binding.
   */
  async _verifyLivePreconditions(auth, request, requestor, { phase = 'preflight', priorSteps = [] } = {}) {
    const liveAuth = this.stateStore.get(auth.authorizationId)
    check(liveAuth, 'Unknown release authorization', 'AUTH_NOT_FOUND')
    check(!liveAuth.revokedAt, 'Release authorization has been revoked', 'AUTH_REVOKED')
    if (phase === 'preflight') {
      check(!liveAuth.consumedAt, 'Release authorization has already been used (replay rejected)', 'AUTH_REPLAY')
    } else {
      check(
        Boolean(liveAuth.consumedAt) && liveAuth.consumedBy === requestor.actor,
        `Authorization consumption state mismatch before ${phase}`,
        'AUTH_STATE_MISMATCH'
      )
    }
    check(Date.parse(liveAuth.expiresAt) > Date.parse(this.now()), `Release authorization expired before ${phase}`, 'AUTH_EXPIRED')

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
    check(
      safeDigestEqual(requestedBinding, liveAuth.bindingDigest),
      'Request parameters drifted from authorized binding (target, plan, SHA, artifact, or rollback mismatch)',
      'BINDING_MISMATCH'
    )

    const mergeStep = priorSteps.find(s => s.action === 'merge_pr' && s.ok)
    const pr = await this.github.getPullRequest({ repo: liveAuth.repo, prNumber: liveAuth.prNumber })
    check(pr, 'Pull request could not be fetched from GitHub', 'PR_NOT_FOUND')
    check(!pr.draft, 'Draft PRs cannot be released', 'PR_DRAFT')
    check(pr.headSha === liveAuth.headSha, `Head SHA drift detected before ${phase} (expected ${liveAuth.headSha}, live ${pr.headSha})`, 'STALE_SHA')
    check(pr.baseBranch === liveAuth.baseBranch, `Base branch drift detected before ${phase}`, 'BASE_MISMATCH')
    if (mergeStep) {
      check(
        pr.state === 'closed' && pr.merged === true,
        `Expected merged PR state after merge_pr before ${phase}`,
        'PR_STATE_TRANSITION_INVALID'
      )
      check(
        typeof pr.mergeCommitSha === 'string' && SHA40_RE.test(pr.mergeCommitSha) && pr.mergeCommitSha === mergeStep.mergeSha,
        `Live PR mergeCommitSha does not match verified merge receipt before ${phase}`,
        'RECEIPT_MISMATCH'
      )
    } else {
      check(pr.state === 'open', `PR is no longer open before ${phase}`, 'PR_NOT_OPEN')
    }

    check(pr.author !== liveAuth.issuer, 'Self-approval prohibited: PR author cannot approve own release', 'SELF_APPROVAL')
    check(requestor.actor !== liveAuth.issuer, 'Requestor and approver must be independent identities', 'SELF_APPROVAL')
    check(!safeDigestEqual(requestor.digest, liveAuth.issuerDigest), 'Shared credentials between requestor and approver are prohibited', 'SHARED_CREDENTIAL')

    // Live independent exact-head approval and zero outstanding change requests.
    const reviews = await this.github.getReviews({ repo: liveAuth.repo, prNumber: liveAuth.prNumber })
    const latestByReviewer = new Map()
    for (const r of reviews || []) latestByReviewer.set(r.reviewer, r)
    const outstandingChanges = [...latestByReviewer.values()].filter(r => r.state === 'CHANGES_REQUESTED')
    check(outstandingChanges.length === 0, `Outstanding CHANGES_REQUESTED review blocks release before ${phase}`, 'CHANGES_REQUESTED')
    const approverReview = latestByReviewer.get(liveAuth.issuer)
    check(
      approverReview && approverReview.state === 'APPROVED' && approverReview.commitId === liveAuth.headSha,
      `Independent exact-head approval on current headSha required before ${phase}`,
      'MISSING_APPROVAL'
    )

    // Live #129 enforced branch protections with zero bypasses.
    const protection = await this.github.getBranchProtection({ repo: liveAuth.repo, branch: liveAuth.baseBranch })
    check(protection && protection.enforced === true, `Branch protection (#129) must be enforced before ${phase}`, 'UNPROTECTED_BRANCH')
    check((protection.bypassCount ?? 1) === 0, `Branch protection bypasses are prohibited (#129) before ${phase}`, 'BYPASS_DETECTED')

    // Live required trusted CI checks on intended integration commit.
    const requiredChecks = new Set([liveAuth.baseBranch === 'rblvnt.agents' ? 'worker-tests' : 'main-tests'])
    for (const s of liveAuth.orderedPlan) {
      if (s.requiredCheck) requiredChecks.add(s.requiredCheck)
    }
    const checks = await this.github.getChecks({ repo: liveAuth.repo, sha: liveAuth.headSha })
    const checkSummary = []
    for (const name of requiredChecks) {
      const found = (checks || []).find(c => c.name === name && c.trusted === true)
      check(found && found.status === 'completed' && found.conclusion === 'success', `Required trusted CI check not green before ${phase}: ${name}`, 'CI_FAILED')
      checkSummary.push({ name: found.name, conclusion: found.conclusion, runId: found.runId })
    }

    // Live #221 fail-closed zero-cost billing guard.
    const billing = await this.billingGuard.verify({
      repo: liveAuth.repo,
      headSha: liveAuth.headSha,
      targetEnv: liveAuth.targetEnv,
      phase
    })
    check(
      billing && billing.passed === true && billing.estimatedMonthlyCostUsd === 0 && billing.paidTriggersDisabled === true,
      `Billing safeguard (#221) failed closed before ${phase}: ${billing?.reason || 'unverified zero-cost state'}`,
      'BILLING_GUARD_FAILED'
    )

    check(Date.parse(liveAuth.expiresAt) > Date.parse(this.now()), `Release authorization expired during ${phase} verification`, 'AUTH_EXPIRED')
    return { pr, checkSummary, billing }
  }

  /**
   * Steve requests execution using his revocable requestor identity.
   * Acquires shared durable cross-target locks, verifies all live preconditions,
   * atomically consumes the single-use authorization in SQLite, repeats FULL live
   * revalidation before every mutating/verification step, requires actual returned
   * deployment/merge identifiers (never falling back to requested headSha), rolls back
   * any completed mutations on mid-flight or smoke failure, and logs a Lab audit record.
   */
  async executeRelease(request) {
    this.assertEnabled()
    const requestor = this.authenticateActor(request.requestorCredential, 'requestor')
    const auth = this.stateStore.get(request.authorizationId)
    check(auth, 'Unknown release authorization', 'AUTH_NOT_FOUND')
    check(!auth.revokedAt, 'Release authorization has been revoked', 'AUTH_REVOKED')
    check(!auth.consumedAt, 'Release authorization has already been used (replay rejected)', 'AUTH_REPLAY')
    check(Date.parse(auth.expiresAt) > Date.parse(this.now()), 'Release authorization has expired', 'AUTH_EXPIRED')

    const resourceKeys = computeLockResourceKeys({
      repo: auth.repo,
      targetEnv: auth.targetEnv,
      baseBranch: auth.baseBranch,
      orderedPlan: auth.orderedPlan
    })
    const lock = this.stateStore.acquireLocks({
      resourceKeys,
      authorizationId: auth.authorizationId,
      ownerActor: requestor.actor,
      nowIso: this.now(),
      leaseMs: this.lockLeaseMs
    })

    const stepResults = []
    const mutatedActions = new Set()
    let workerReceipt = null
    let mergeReceipt = null
    let deployedSha = null
    let smokeResult = null
    let rollbackResult = null
    let checks = []
    let finalStatus = 'failed'

    try {
      const pre = await this._verifyLivePreconditions(auth, request, requestor, {
        phase: 'preflight',
        priorSteps: stepResults
      })
      checks = pre.checkSummary

      // Durable conditional consume inside SQLite IMMEDIATE transaction before any mutation.
      this.stateStore.consume(auth.authorizationId, requestor.actor, this.now())

      for (const step of auth.orderedPlan) {
        if (step.action !== 'smoke_check') {
          const stepPre = await this._verifyLivePreconditions(auth, request, requestor, {
            phase: step.action,
            priorSteps: stepResults
          })
          checks = stepPre.checkSummary
        }

        if (step.action === 'deploy_worker') {
          const scoped = await this.cloudflare.deployWorker({
            workerName: step.target,
            headSha: auth.headSha,
            artifactDigest: auth.artifactDigest,
            scope: 'worker_deploy_only'
          })
          check(
            scoped && typeof scoped.versionId === 'string' && RECEIPT_ID_RE.test(scoped.versionId.trim()),
            'Worker deployment receipt missing required versionId',
            'MISSING_RECEIPT'
          )
          check(
            typeof scoped.deployedSha === 'string' && SHA40_RE.test(scoped.deployedSha),
            'Worker deployment receipt missing actual 40-character deployedSha',
            'MISSING_RECEIPT'
          )
          check(
            scoped.deployedSha === auth.headSha,
            `Worker deployment receipt SHA mismatch (expected ${auth.headSha}, got ${scoped.deployedSha})`,
            'RECEIPT_MISMATCH'
          )
          workerReceipt = { versionId: scoped.versionId.trim(), deployedSha: scoped.deployedSha }
          deployedSha = workerReceipt.deployedSha
          mutatedActions.add('deploy_worker')
          stepResults.push({
            action: step.action,
            target: step.target,
            ok: true,
            versionId: workerReceipt.versionId,
            deployedSha: workerReceipt.deployedSha
          })
        } else if (step.action === 'merge_pr') {
          const merged = await this.github.mergePullRequest({
            repo: auth.repo,
            prNumber: auth.prNumber,
            expectedHeadSha: auth.headSha,
            scope: 'repo_pr_merge_only'
          })
          check(
            merged && merged.merged === true && typeof merged.mergeSha === 'string' && SHA40_RE.test(merged.mergeSha),
            'PR merge receipt missing required merged:true and actual 40-character mergeSha',
            'MISSING_RECEIPT'
          )
          mergeReceipt = { mergeSha: merged.mergeSha }
          deployedSha = mergeReceipt.mergeSha
          mutatedActions.add('merge_pr')
          stepResults.push({
            action: step.action,
            target: step.target,
            ok: true,
            mergeSha: mergeReceipt.mergeSha
          })
        } else if (step.action === 'verify_pages') {
          const expectedPublishedSha = mergeReceipt?.mergeSha || workerReceipt?.deployedSha || null
          check(
            Boolean(expectedPublishedSha),
            'Cannot verify Pages without an actual merge or deployment receipt',
            'MISSING_RECEIPT'
          )
          const verified = await this.github.verifyPages({
            repo: auth.repo,
            target: step.target,
            expectedSha: expectedPublishedSha
          })
          check(
            verified && verified.ok === true && typeof verified.url === 'string' && verified.url.startsWith('https://'),
            'GitHub Pages publication verification failed or missing HTTPS URL receipt',
            'PAGES_VERIFY_FAILED'
          )
          check(
            typeof verified.deployedSha === 'string' && SHA40_RE.test(verified.deployedSha),
            'GitHub Pages verification receipt missing actual 40-character deployedSha',
            'MISSING_RECEIPT'
          )
          check(
            verified.deployedSha === expectedPublishedSha,
            `GitHub Pages receipt SHA mismatch (expected ${expectedPublishedSha}, got ${verified.deployedSha})`,
            'RECEIPT_MISMATCH'
          )
          stepResults.push({
            action: step.action,
            target: step.target,
            ok: true,
            url: verified.url,
            deployedSha: verified.deployedSha
          })
        } else if (step.action === 'smoke_check') {
          const verifiedTargetSha = mergeReceipt?.mergeSha || workerReceipt?.deployedSha || null
          check(
            Boolean(verifiedTargetSha),
            'Cannot execute smoke check without an actual deployment or merge receipt',
            'MISSING_RECEIPT'
          )
          smokeResult = await this.smokeRunner.run({
            target: step.target,
            deployedSha: verifiedTargetSha,
            workerVersionId: workerReceipt?.versionId || null,
            mergeSha: mergeReceipt?.mergeSha || null
          })
          stepResults.push({
            action: step.action,
            target: step.target,
            ok: Boolean(smokeResult?.ok),
            deployedSha: verifiedTargetSha,
            detail: smokeResult?.detail || ''
          })
          if (!smokeResult?.ok) {
            rollbackResult = await this._executeRollback(auth, {
              reason: 'smoke_check_failed',
              mutatedActions
            })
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
        workerVersionId: workerReceipt?.versionId || null,
        mergeSha: mergeReceipt?.mergeSha || null,
        targetEnv: auth.targetEnv,
        locks: lock.resourceKeys,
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
      if (mutatedActions.size > 0 && !rollbackResult) {
        try {
          rollbackResult = await this._executeRollback(auth, {
            reason: err.code || 'MID_FLIGHT_ABORT',
            mutatedActions
          })
          err.rollback = rollbackResult
        } catch (rbErr) {
          rollbackResult = { triggered: true, reason: err.code || 'MID_FLIGHT_ABORT', error: rbErr.message, actions: [] }
          err.rollback = rollbackResult
        }
      }
      if (this.labAudit) {
        await this.labAudit.record({
          actor: requestor.actor,
          approver: auth.issuer,
          authorizationId: auth.authorizationId,
          repo: auth.repo,
          prNumber: auth.prNumber,
          headSha: auth.headSha,
          deployedSha,
          workerVersionId: workerReceipt?.versionId || null,
          mergeSha: mergeReceipt?.mergeSha || null,
          targetEnv: auth.targetEnv,
          locks: lock.resourceKeys,
          checks,
          steps: stepResults,
          smoke: smokeResult,
          rollback: rollbackResult,
          status: rollbackResult ? 'rejected_rolled_back' : 'rejected',
          errorCode: err.code || 'ERROR',
          error: err.message,
          timestamp: this.now()
        })
      }
      throw err
    } finally {
      this.stateStore.releaseLocks(lock.lockToken)
    }
  }

  async _executeRollback(auth, { reason = 'smoke_check_failed', mutatedActions = null } = {}) {
    const actions = []
    for (const rb of auth.rollbackPlan) {
      if (rb.action === 'rollback_worker') {
        if (mutatedActions && !mutatedActions.has('deploy_worker')) continue
        const res = await this.cloudflare.rollbackWorker({
          workerName: rb.target,
          versionId: rb.previousVersionOrSha,
          scope: 'worker_deploy_only'
        })
        const receiptOk = Boolean(
          res && res.ok === true && typeof res.restoredVersionId === 'string' && res.restoredVersionId.trim() === rb.previousVersionOrSha
        )
        actions.push({
          action: rb.action,
          target: rb.target,
          restored: rb.previousVersionOrSha,
          restoredVersionId: res?.restoredVersionId || null,
          ok: receiptOk
        })
      } else if (rb.action === 'revert_pr') {
        if (mutatedActions && !mutatedActions.has('merge_pr')) continue
        const res = await this.github.revertCommit({
          repo: auth.repo,
          baseBranch: auth.baseBranch,
          revertToSha: rb.previousVersionOrSha,
          scope: 'repo_pr_merge_only'
        })
        const receiptOk = Boolean(
          res && res.ok === true && typeof res.revertCommitSha === 'string' && SHA40_RE.test(res.revertCommitSha)
        )
        actions.push({
          action: rb.action,
          target: rb.target,
          restored: rb.previousVersionOrSha,
          revertCommitSha: res?.revertCommitSha || null,
          ok: receiptOk
        })
      }
    }
    return { triggered: true, reason, actions }
  }
}

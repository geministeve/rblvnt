import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'

export const RELEASE_DISPATCHER_DEFAULT_ENABLED = false
export const ALLOWED_STEP_ACTIONS = Object.freeze(['deploy_worker', 'merge_pr', 'verify_pages', 'smoke_check'])
export const ALLOWED_ROLLBACK_ACTIONS = Object.freeze(['rollback_worker', 'revert_pr'])
export const ALLOWED_TARGETS = Object.freeze(['rblvnt-agents', 'rblvnt-pages', 'rblvnt-full'])
export const ALLOWED_BYPASS_VERIFICATION_PHASES = Object.freeze([
  'preflight',
  'deploy_worker',
  'merge_pr',
  'verify_pages',
  'revert_pr'
])
export const MAX_BYPASS_EVIDENCE_TTL_MS = 5 * 60 * 1000
export const MAX_BYPASS_EVIDENCE_CLOCK_SKEW_MS = 60 * 1000
export const FORBIDDEN_SCOPES = Object.freeze([
  'billing', 'dns', 'repo_admin', 'workflow_write', 'ruleset_write', 'force_push', 'direct_branch_push', 'arbitrary_shell'
])

const SHA40_RE = /^[0-9a-f]{40}$/
const SHA64_RE = /^[0-9a-f]{64}$/
const RECEIPT_ID_RE = /^[A-Za-z0-9._:-]{4,128}$/
const EVIDENCE_NONCE_RE = /^[A-Za-z0-9._:-]{12,128}$/
const DEFAULT_LOCK_LEASE_MS = 15 * 60 * 1000
const REQUIRED_STATE_STORE_METHODS = Object.freeze([
  'save', 'get', 'consume', 'revoke', 'acquireLocks', 'verifyLocks', 'renewLocks', 'releaseLocks'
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

function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(item => canonicalizeJson(item)).join(',')}]`
  const keys = Object.keys(value).sort()
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`
}

/**
 * Validates and canonicalizes a non-empty list of active GitHub Ruleset version
 * records ({ id, enforcement: 'active', updatedAt, rulesDigest }) and rejects
 * any per-ruleset non-empty bypass_actors or non-zero bypassCount fail-closed.
 */
export function normalizeRulesetVersions(rulesetVersions) {
  check(
    Array.isArray(rulesetVersions) && rulesetVersions.length > 0 && rulesetVersions.length <= 20,
    'rulesetVersions must be a non-empty array of active ruleset version records',
    'BYPASS_VERIFICATION_INVALID'
  )
  const seenIds = new Set()
  const normalized = rulesetVersions.map((entry, idx) => {
    check(entry && typeof entry === 'object' && !Array.isArray(entry), `rulesetVersions[${idx}] must be an object`, 'BYPASS_VERIFICATION_INVALID')
    const id = entry.id != null ? String(entry.id).trim() : ''
    check(id.length > 0 && id.length <= 64, `rulesetVersions[${idx}] requires valid id`, 'BYPASS_VERIFICATION_INVALID')
    check(!seenIds.has(id), `Duplicate ruleset id in rulesetVersions: ${id}`, 'BYPASS_VERIFICATION_INVALID')
    seenIds.add(id)
    const enforcement = typeof entry.enforcement === 'string' ? entry.enforcement.trim() : ''
    check(enforcement === 'active', `rulesetVersions[${idx}] must have active enforcement`, 'UNPROTECTED_BRANCH')
    const rawUpdated = typeof entry.updatedAt === 'string'
      ? entry.updatedAt.trim()
      : typeof entry.updated_at === 'string'
        ? entry.updated_at.trim()
        : ''
    const updatedAtMs = rawUpdated ? Date.parse(rawUpdated) : NaN
    check(Number.isFinite(updatedAtMs), `rulesetVersions[${idx}] requires valid ISO updatedAt timestamp`, 'BYPASS_VERIFICATION_INVALID')
    const rulesDigest = typeof entry.rulesDigest === 'string' ? entry.rulesDigest.trim().toLowerCase() : ''
    check(SHA64_RE.test(rulesDigest), `rulesetVersions[${idx}] requires 64-char hex rulesDigest`, 'BYPASS_VERIFICATION_INVALID')
    if (entry.bypassCount !== undefined) {
      check(entry.bypassCount === 0, `rulesetVersions[${idx}] reported non-zero bypassCount`, 'BYPASS_DETECTED')
    }
    if (entry.bypassActors !== undefined) {
      check(Array.isArray(entry.bypassActors) && entry.bypassActors.length === 0, `rulesetVersions[${idx}] reported non-empty bypassActors`, 'BYPASS_DETECTED')
    }
    if (entry.bypass_actors !== undefined) {
      check(Array.isArray(entry.bypass_actors) && entry.bypass_actors.length === 0, `rulesetVersions[${idx}] reported non-empty bypass_actors`, 'BYPASS_DETECTED')
    }
    return {
      id,
      enforcement,
      updatedAt: new Date(updatedAtMs).toISOString(),
      rulesDigest
    }
  })
  normalized.sort((a, b) => a.id.localeCompare(b.id) || a.rulesDigest.localeCompare(b.rulesDigest))
  const digest = sha256Hex(canonicalizeJson(normalized))
  const latestUpdatedAtMs = Math.max(...normalized.map(v => Date.parse(v.updatedAt)))
  return { versions: normalized, digest, latestUpdatedAtMs }
}

function safeDigestEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

export function isDurableSqlitePath(dbPath) {
  if (typeof dbPath !== 'string') return false
  const trimmed = dbPath.trim()
  if (!trimmed) return false
  if (trimmed === ':memory:') return false
  if (/^file::memory:/i.test(trimmed)) return false
  if (/[?&]mode=memory(?:&|$)/i.test(trimmed)) return false
  return true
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
    baseSha: spec.baseSha,
    integrationSha: spec.integrationSha,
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
    baseSha: row.base_sha,
    integrationSha: row.integration_sha,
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
 * Enforces atomic conditional consume, monotonic fencing, lease renewal/verification,
 * durable Worker activation intent tracking, and multi-resource locking across independent
 * dispatcher instances and process restarts via SQLite BEGIN IMMEDIATE transactions.
 */
export class SqliteReleaseStateStore {
  constructor(dbPath = ':memory:') {
    check(typeof dbPath === 'string' && dbPath.trim().length > 0, 'SQLite dbPath must be a non-empty string', 'INVALID_STORE')
    this.dbPath = dbPath
    this._isDurable = isDurableSqlitePath(dbPath)
    this.db = new DatabaseSync(dbPath)
    this._closed = false
    if (this._isDurable) {
      this.db.exec('PRAGMA journal_mode = WAL;')
      this.db.exec('PRAGMA synchronous = FULL;')
    } else {
      this.db.exec('PRAGMA synchronous = NORMAL;')
    }
    this.db.exec('PRAGMA busy_timeout = 5000;')
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS release_authorizations (
        authorization_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        head_sha TEXT NOT NULL,
        base_branch TEXT NOT NULL,
        base_sha TEXT NOT NULL,
        integration_sha TEXT NOT NULL,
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
      CREATE TABLE IF NOT EXISTS release_lock_fences (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        next_fence INTEGER NOT NULL
      );
      INSERT OR IGNORE INTO release_lock_fences (id, next_fence) VALUES (1, 1);
      CREATE TABLE IF NOT EXISTS release_locks (
        resource_key TEXT PRIMARY KEY,
        lock_token TEXT NOT NULL,
        fence_token INTEGER NOT NULL,
        authorization_id TEXT NOT NULL,
        owner_actor TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS worker_activation_intents (
        intent_id TEXT PRIMARY KEY,
        authorization_id TEXT NOT NULL,
        worker_name TEXT NOT NULL,
        uploaded_version_id TEXT NOT NULL,
        previous_version_id TEXT,
        head_sha TEXT NOT NULL,
        base_sha TEXT,
        previous_git_sha TEXT,
        integration_sha TEXT NOT NULL,
        fence_token INTEGER NOT NULL,
        status TEXT NOT NULL,
        observed_active_version_id TEXT,
        detail TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ruleset_bypass_verifications (
        verification_id TEXT PRIMARY KEY,
        evidence_nonce TEXT NOT NULL UNIQUE,
        verifier TEXT NOT NULL,
        verifier_digest TEXT NOT NULL,
        repo TEXT NOT NULL,
        branch TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        head_sha TEXT NOT NULL,
        base_sha TEXT NOT NULL,
        integration_sha TEXT NOT NULL,
        attempt_id TEXT NOT NULL,
        phase TEXT NOT NULL,
        ruleset_versions_json TEXT NOT NULL,
        ruleset_versions_digest TEXT NOT NULL,
        enforced INTEGER NOT NULL,
        bypass_count INTEGER NOT NULL,
        bypass_actors_json TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        checked_at_ms INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        recorded_at TEXT NOT NULL,
        consumed_at TEXT,
        consumed_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_ruleset_bypass_lookup
        ON ruleset_bypass_verifications (repo, branch, attempt_id, phase, consumed_at);
    `)
    // Idempotent schema migration for pre-existing durable SQLite databases
    const intentCols = new Set(
      this.db.prepare('PRAGMA table_info(worker_activation_intents)').all().map(c => c.name)
    )
    if (!intentCols.has('base_sha')) {
      this.db.exec('ALTER TABLE worker_activation_intents ADD COLUMN base_sha TEXT')
    }
    if (!intentCols.has('previous_git_sha')) {
      this.db.exec('ALTER TABLE worker_activation_intents ADD COLUMN previous_git_sha TEXT')
    }
  }

  get isDurable() {
    return this._isDurable && !this._closed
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
          authorization_id, repo, pr_number, head_sha, base_branch, base_sha, integration_sha,
          target_env, artifact_digest, ordered_plan_json, rollback_plan_json, binding_digest,
          issuer, issuer_digest, issued_at, expires_at, expires_at_ms,
          consumed_at, consumed_by, revoked_at, revoke_reason
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        record.authorizationId,
        record.repo,
        record.prNumber,
        record.headSha,
        record.baseBranch,
        record.baseSha,
        record.integrationSha,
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
   * SQLite IMMEDIATE transaction with a monotonic fencing token. Fails closed without
   * partial lock acquisition if any overlapping resource is currently leased.
   */
  acquireLocks({ resourceKeys, authorizationId, ownerActor, nowIso, leaseMs = DEFAULT_LOCK_LEASE_MS }) {
    const sortedKeys = [...new Set(resourceKeys)].sort()
    check(sortedKeys.length > 0, 'At least one lock resource key is required', 'INVALID_LOCK')
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid lock timestamp', 'INVALID_TIME')
    check(Number.isFinite(leaseMs) && leaseMs > 0, 'Positive lock leaseMs is required', 'INVALID_LOCK')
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

      const fenceRow = this.db.prepare('SELECT next_fence FROM release_lock_fences WHERE id = 1').get()
      const fenceToken = Number(fenceRow.next_fence)
      this.db.prepare('UPDATE release_lock_fences SET next_fence = ? WHERE id = 1').run(fenceToken + 1)

      const insertLock = this.db.prepare(`
        INSERT INTO release_locks (resource_key, lock_token, fence_token, authorization_id, owner_actor, acquired_at, expires_at_ms)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      for (const key of sortedKeys) {
        insertLock.run(key, lockToken, fenceToken, authorizationId, ownerActor, nowIso, expiresAtMs)
      }
      return { lockToken, fenceToken, resourceKeys: sortedKeys, expiresAtMs }
    })
  }

  /**
   * Verifies that all expected resource locks are still actively held by this lockToken
   * and have not expired or been superseded by another release instance.
   */
  verifyLocks({ lockToken, resourceKeys, authorizationId, nowIso }) {
    const sortedKeys = [...new Set(resourceKeys)].sort()
    check(typeof lockToken === 'string' && lockToken.length > 0 && sortedKeys.length > 0, 'Valid lockToken and resourceKeys required', 'LOCK_LEASE_EXPIRED')
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid lock verification timestamp', 'INVALID_TIME')

    return this._tx(() => {
      const selectLock = this.db.prepare(
        'SELECT lock_token, fence_token, authorization_id, expires_at_ms FROM release_locks WHERE resource_key = ?'
      )
      let minExpiresAtMs = Infinity
      let fenceToken = null
      for (const key of sortedKeys) {
        const row = selectLock.get(key)
        check(
          row &&
          row.lock_token === lockToken &&
          row.authorization_id === authorizationId &&
          Number(row.expires_at_ms) > nowMs,
          `Release lock lease expired or ownership lost for ${key}; aborting to prevent concurrent mutation`,
          'LOCK_LEASE_EXPIRED'
        )
        fenceToken = Number(row.fence_token)
        if (Number(row.expires_at_ms) < minExpiresAtMs) minExpiresAtMs = Number(row.expires_at_ms)
      }
      return { lockToken, fenceToken, resourceKeys: sortedKeys, expiresAtMs: minExpiresAtMs }
    })
  }

  /**
   * Atomically extends an actively held, unexpired lock lease. Never resurrects an
   * expired or lost lock; fails closed with LOCK_LEASE_EXPIRED if any resource key
   * has expired or been acquired by another instance.
   */
  renewLocks({ lockToken, resourceKeys, authorizationId, nowIso, leaseMs = DEFAULT_LOCK_LEASE_MS }) {
    const sortedKeys = [...new Set(resourceKeys)].sort()
    check(typeof lockToken === 'string' && lockToken.length > 0 && sortedKeys.length > 0, 'Valid lockToken and resourceKeys required', 'LOCK_LEASE_EXPIRED')
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid lock renewal timestamp', 'INVALID_TIME')
    check(Number.isFinite(leaseMs) && leaseMs > 0, 'Positive lock leaseMs is required', 'INVALID_LOCK')
    const newExpiresAtMs = nowMs + leaseMs

    return this._tx(() => {
      const updateLock = this.db.prepare(`
        UPDATE release_locks
        SET expires_at_ms = ?
        WHERE resource_key = ?
          AND lock_token = ?
          AND authorization_id = ?
          AND expires_at_ms > ?
      `)
      for (const key of sortedKeys) {
        const res = updateLock.run(newExpiresAtMs, key, lockToken, authorizationId, nowMs)
        check(
          Number(res.changes) === 1,
          `Release lock lease expired or ownership lost for ${key}; cannot renew`,
          'LOCK_LEASE_EXPIRED'
        )
      }
      return { lockToken, resourceKeys: sortedKeys, expiresAtMs: newExpiresAtMs }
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
      .prepare('SELECT resource_key, lock_token, fence_token, authorization_id, owner_actor, acquired_at, expires_at_ms FROM release_locks WHERE expires_at_ms > ? ORDER BY resource_key')
      .all(nowMs)
  }

  /**
   * Durably persists a Worker version upload ID and activation intent BEFORE
   * sending the traffic-switching POST /deployments request so lost responses
   * or process restarts can reconcile actual live traffic safely.
   */
  recordWorkerActivationIntent({
    authorizationId,
    workerName,
    uploadedVersionId,
    previousVersionId = null,
    headSha,
    baseSha = null,
    previousGitSha = null,
    integrationSha,
    fenceToken,
    nowIso
  }) {
    check(typeof workerName === 'string' && workerName.trim().length > 0, 'workerName required for activation intent', 'INVALID_TARGET')
    check(typeof uploadedVersionId === 'string' && uploadedVersionId.trim().length >= 4, 'uploadedVersionId required for activation intent', 'INVALID_INTENT')
    check(Number.isInteger(fenceToken) && fenceToken > 0, 'Valid positive fenceToken required for activation intent', 'LOCK_LEASE_EXPIRED')
    const ts = nowIso || new Date().toISOString()
    const intentId = 'wint_' + randomBytes(12).toString('hex')
    return this._tx(() => {
      this.db.prepare(`
        INSERT INTO worker_activation_intents (
          intent_id, authorization_id, worker_name, uploaded_version_id, previous_version_id,
          head_sha, base_sha, previous_git_sha, integration_sha, fence_token, status, observed_active_version_id, detail,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        intentId,
        authorizationId || 'direct',
        workerName.trim(),
        uploadedVersionId.trim(),
        previousVersionId ? String(previousVersionId).trim() : null,
        headSha || '',
        baseSha ? String(baseSha).trim() : null,
        previousGitSha ? String(previousGitSha).trim() : null,
        integrationSha || '',
        fenceToken,
        'activating',
        null,
        'persisted_before_traffic_post',
        ts,
        ts
      )
      return this.getWorkerActivationIntent(intentId)
    })
  }

  updateWorkerActivationIntent(intentId, { status, observedActiveVersionId = null, detail = null, nowIso } = {}) {
    check(typeof intentId === 'string' && intentId.length > 0, 'intentId required', 'INVALID_INTENT')
    const ts = nowIso || new Date().toISOString()
    return this._tx(() => {
      const res = this.db.prepare(`
        UPDATE worker_activation_intents
        SET status = ?, observed_active_version_id = ?, detail = ?, updated_at = ?
        WHERE intent_id = ?
      `).run(status, observedActiveVersionId, detail, ts, intentId)
      check(Number(res.changes) === 1, `Unknown worker activation intent: ${intentId}`, 'INTENT_NOT_FOUND')
      return this.getWorkerActivationIntent(intentId)
    })
  }

  getWorkerActivationIntent(intentId) {
    check(!this._closed, 'Release state store is closed', 'STORE_CLOSED')
    if (typeof intentId !== 'string' || !intentId) return null
    const row = this.db
      .prepare('SELECT * FROM worker_activation_intents WHERE intent_id = ?')
      .get(intentId)
    if (!row) return null
    return {
      intentId: row.intent_id,
      authorizationId: row.authorization_id,
      workerName: row.worker_name,
      uploadedVersionId: row.uploaded_version_id,
      previousVersionId: row.previous_version_id || null,
      headSha: row.head_sha,
      baseSha: row.base_sha || null,
      previousGitSha: row.previous_git_sha || null,
      integrationSha: row.integration_sha,
      fenceToken: Number(row.fence_token),
      status: row.status,
      observedActiveVersionId: row.observed_active_version_id || null,
      detail: row.detail || null,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    }
  }

  getPendingWorkerActivationIntents(workerName = null) {
    check(!this._closed, 'Release state store is closed', 'STORE_CLOSED')
    const rows = workerName
      ? this.db
          .prepare("SELECT * FROM worker_activation_intents WHERE worker_name = ? AND status IN ('activating', 'manual_recovery_required') ORDER BY created_at ASC")
          .all(workerName)
      : this.db
          .prepare("SELECT * FROM worker_activation_intents WHERE status IN ('activating', 'manual_recovery_required') ORDER BY created_at ASC")
          .all()
    return rows.map(row => ({
      intentId: row.intent_id,
      authorizationId: row.authorization_id,
      workerName: row.worker_name,
      uploadedVersionId: row.uploaded_version_id,
      previousVersionId: row.previous_version_id || null,
      headSha: row.head_sha,
      baseSha: row.base_sha || null,
      previousGitSha: row.previous_git_sha || null,
      integrationSha: row.integration_sha,
      fenceToken: Number(row.fence_token),
      status: row.status,
      observedActiveVersionId: row.observed_active_version_id || null,
      detail: row.detail || null,
      createdAt: row.created_at,
      updatedAt: row.updated_at
    }))
  }

  /**
   * Durably records one single-use, short-lived, phase-bound independent zero-bypass
   * GitHub Ruleset verification submitted by an authorized reviewer outside the runner.
   * Rejects non-empty bypass lists, non-active rulesets, excessive TTL / snapshot fallback,
   * future-dated checks, or replayed evidenceNonce fail-closed.
   */
  recordRulesetVerification(evidence, nowIso = new Date().toISOString()) {
    check(evidence && typeof evidence === 'object' && !Array.isArray(evidence), 'Ruleset verification evidence object required', 'BYPASS_VERIFICATION_INVALID')
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid verification timestamp', 'INVALID_TIME')
    check(evidence.repo === 'rebelventures/rblvnt', 'Repository outside allowlist (rebelventures/rblvnt only)', 'INVALID_REPO')
    check(['main', 'rblvnt.agents'].includes(evidence.branch), 'Branch must be main or rblvnt.agents', 'INVALID_BASE')
    check(Number.isInteger(evidence.prNumber) && evidence.prNumber > 0, 'Valid PR number required for ruleset verification', 'INVALID_PR')
    check(SHA40_RE.test(evidence.headSha || ''), 'Full 40-character headSha required for ruleset verification', 'INVALID_SHA')
    check(SHA40_RE.test(evidence.baseSha || ''), 'Full 40-character baseSha required for ruleset verification', 'INVALID_BASE_SHA')
    check(SHA40_RE.test(evidence.integrationSha || ''), 'Full 40-character integrationSha required for ruleset verification', 'INVALID_INTEGRATION_SHA')
    check(typeof evidence.attemptId === 'string' && RECEIPT_ID_RE.test(evidence.attemptId.trim()), 'Valid attemptId required for ruleset verification', 'BYPASS_VERIFICATION_INVALID')
    check(ALLOWED_BYPASS_VERIFICATION_PHASES.includes(evidence.phase), `Disallowed verification phase: ${String(evidence.phase)}`, 'BYPASS_VERIFICATION_INVALID')
    check(typeof evidence.evidenceNonce === 'string' && EVIDENCE_NONCE_RE.test(evidence.evidenceNonce.trim()), 'Valid unique evidenceNonce (12-128 chars) required', 'BYPASS_VERIFICATION_INVALID')
    check(typeof evidence.verifier === 'string' && evidence.verifier.trim().length > 0, 'Verifier identity required', 'AUTH_FAILED')
    check(typeof evidence.verifierDigest === 'string' && SHA64_RE.test(evidence.verifierDigest), 'Valid verifierDigest required', 'AUTH_FAILED')

    check(evidence.enforced === true, 'Ruleset verification must attest enforced === true', 'UNPROTECTED_BRANCH')
    check(evidence.bypassCount === 0, 'Ruleset verification must attest bypassCount === 0 (non-empty bypass rejected)', 'BYPASS_DETECTED')
    check(
      Array.isArray(evidence.bypassActors) && evidence.bypassActors.length === 0,
      'Ruleset verification must attest empty bypassActors [] (non-empty bypass rejected)',
      'BYPASS_DETECTED'
    )

    const { versions, digest, latestUpdatedAtMs } = normalizeRulesetVersions(evidence.rulesetVersions)

    const checkedAtMs = Date.parse(evidence.checkedAt || '')
    const expiresAtMs = Date.parse(evidence.expiresAt || '')
    check(Number.isFinite(checkedAtMs), 'Valid ISO checkedAt timestamp required', 'BYPASS_VERIFICATION_INVALID')
    check(Number.isFinite(expiresAtMs), 'Valid ISO expiresAt timestamp required', 'BYPASS_VERIFICATION_INVALID')
    check(
      checkedAtMs <= nowMs + MAX_BYPASS_EVIDENCE_CLOCK_SKEW_MS,
      'Ruleset verification checkedAt cannot be in the future',
      'BYPASS_VERIFICATION_INVALID'
    )
    check(
      checkedAtMs + MAX_BYPASS_EVIDENCE_CLOCK_SKEW_MS >= latestUpdatedAtMs,
      'Ruleset verification checkedAt predates ruleset updatedAt version timestamp',
      'BYPASS_VERIFICATION_CHANGED'
    )
    check(expiresAtMs > checkedAtMs, 'Ruleset verification expiresAt must be after checkedAt', 'BYPASS_VERIFICATION_INVALID')
    check(
      expiresAtMs - checkedAtMs <= MAX_BYPASS_EVIDENCE_TTL_MS,
      `Ruleset verification TTL exceeds maximum ${MAX_BYPASS_EVIDENCE_TTL_MS / 1000}s (snapshot fallback prohibited)`,
      'BYPASS_VERIFICATION_STALE'
    )
    check(expiresAtMs > nowMs, 'Ruleset verification evidence has already expired', 'BYPASS_VERIFICATION_STALE')
    check(
      nowMs - checkedAtMs <= MAX_BYPASS_EVIDENCE_TTL_MS,
      'Ruleset verification evidence is stale (checkedAt outside freshness window)',
      'BYPASS_VERIFICATION_STALE'
    )

    const verificationId = 'rbv_' + randomBytes(12).toString('hex')
    const attemptId = evidence.attemptId.trim()
    const evidenceNonce = evidence.evidenceNonce.trim()
    const checkedAtIso = new Date(checkedAtMs).toISOString()
    const expiresAtIso = new Date(expiresAtMs).toISOString()

    return this._tx(() => {
      const existingNonce = this.db
        .prepare('SELECT verification_id FROM ruleset_bypass_verifications WHERE evidence_nonce = ?')
        .get(evidenceNonce)
      check(!existingNonce, 'Duplicate ruleset verification evidenceNonce (replay rejected)', 'BYPASS_VERIFICATION_REPLAYED')

      this.db.prepare(`
        INSERT INTO ruleset_bypass_verifications (
          verification_id, evidence_nonce, verifier, verifier_digest,
          repo, branch, pr_number, head_sha, base_sha, integration_sha,
          attempt_id, phase, ruleset_versions_json, ruleset_versions_digest,
          enforced, bypass_count, bypass_actors_json,
          checked_at, checked_at_ms, expires_at, expires_at_ms, recorded_at,
          consumed_at, consumed_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
      `).run(
        verificationId,
        evidenceNonce,
        evidence.verifier.trim(),
        evidence.verifierDigest,
        evidence.repo,
        evidence.branch,
        evidence.prNumber,
        evidence.headSha,
        evidence.baseSha,
        evidence.integrationSha,
        attemptId,
        evidence.phase,
        JSON.stringify(versions),
        digest,
        1,
        0,
        '[]',
        checkedAtIso,
        checkedAtMs,
        expiresAtIso,
        expiresAtMs,
        nowIso
      )

      return {
        verificationId,
        evidenceNonce,
        verifier: evidence.verifier.trim(),
        repo: evidence.repo,
        branch: evidence.branch,
        prNumber: evidence.prNumber,
        headSha: evidence.headSha,
        baseSha: evidence.baseSha,
        integrationSha: evidence.integrationSha,
        attemptId,
        phase: evidence.phase,
        rulesetVersions: versions,
        rulesetVersionsDigest: digest,
        enforced: true,
        bypassCount: 0,
        checkedAt: checkedAtIso,
        expiresAt: expiresAtIso,
        recordedAt: nowIso,
        consumedAt: null
      }
    })
  }

  /**
   * Atomically validates and consumes ONE unused independent zero-bypass ruleset
   * verification record inside a SQLite IMMEDIATE transaction. Rejects absent,
   * replayed, stale, changed-ruleset, mismatched-binding, non-empty, or revoked-verifier
   * evidence fail-closed.
   */
  consumeRulesetVerification({
    repo,
    branch,
    prNumber,
    headSha,
    baseSha,
    integrationSha,
    attemptId,
    phase,
    liveRulesetVersions,
    nowIso = new Date().toISOString(),
    consumedBy = 'runner',
    assertVerifierActive = null
  }) {
    const nowMs = Date.parse(nowIso)
    check(Number.isFinite(nowMs), 'Invalid verification consumption timestamp', 'INVALID_TIME')
    check(typeof attemptId === 'string' && RECEIPT_ID_RE.test(attemptId.trim()), 'Valid attemptId required to verify ruleset evidence', 'BYPASS_VERIFICATION_MISSING')
    check(ALLOWED_BYPASS_VERIFICATION_PHASES.includes(phase), `Invalid verification phase: ${String(phase)}`, 'BYPASS_VERIFICATION_INVALID')

    const liveNorm = normalizeRulesetVersions(liveRulesetVersions)
    const cleanAttemptId = attemptId.trim()

    return this._tx(() => {
      const rows = this.db
        .prepare(`
          SELECT * FROM ruleset_bypass_verifications
          WHERE repo = ? AND branch = ? AND attempt_id = ? AND phase = ?
          ORDER BY recorded_at DESC, rowid DESC
        `)
        .all(repo, branch, cleanAttemptId, phase)

      check(
        rows.length > 0,
        `Independent zero-bypass ruleset verification missing for ${repo}:${branch} attempt=${cleanAttemptId} phase=${phase}`,
        'BYPASS_VERIFICATION_MISSING'
      )

      const unconsumed = rows.filter(r => !r.consumed_at)
      check(
        unconsumed.length > 0,
        `Independent zero-bypass ruleset verification already consumed for ${repo}:${branch} attempt=${cleanAttemptId} phase=${phase} (replay rejected)`,
        'BYPASS_VERIFICATION_REPLAYED'
      )

      const row = unconsumed[0]

      check(
        Number(row.pr_number) === prNumber &&
        row.head_sha === headSha &&
        row.base_sha === baseSha &&
        row.integration_sha === integrationSha,
        `Ruleset verification PR/SHA binding mismatch for phase ${phase} (expected PR#${prNumber} ${headSha}/${baseSha}/${integrationSha})`,
        'BYPASS_VERIFICATION_MISMATCH'
      )

      check(Number(row.enforced) === 1, `Ruleset verification did not attest active enforcement before ${phase}`, 'UNPROTECTED_BRANCH')
      check(
        Number(row.bypass_count) === 0 && row.bypass_actors_json === '[]',
        `Ruleset verification attested non-empty bypass actors before ${phase}`,
        'BYPASS_DETECTED'
      )

      const checkedAtMs = Number(row.checked_at_ms)
      const expiresAtMs = Number(row.expires_at_ms)
      check(
        checkedAtMs <= nowMs + MAX_BYPASS_EVIDENCE_CLOCK_SKEW_MS,
        `Ruleset verification checkedAt is in the future before ${phase}`,
        'BYPASS_VERIFICATION_INVALID'
      )
      check(
        expiresAtMs > nowMs &&
        nowMs - checkedAtMs <= MAX_BYPASS_EVIDENCE_TTL_MS &&
        expiresAtMs - checkedAtMs <= MAX_BYPASS_EVIDENCE_TTL_MS,
        `Ruleset verification evidence is stale or expired before ${phase}`,
        'BYPASS_VERIFICATION_STALE'
      )

      check(
        safeDigestEqual(row.ruleset_versions_digest, liveNorm.digest) &&
        checkedAtMs + MAX_BYPASS_EVIDENCE_CLOCK_SKEW_MS >= liveNorm.latestUpdatedAtMs,
        `Live GitHub Ruleset version changed since independent verification before ${phase} (expected ${row.ruleset_versions_digest.slice(0, 12)}, live ${liveNorm.digest.slice(0, 12)})`,
        'BYPASS_VERIFICATION_CHANGED'
      )

      const attestedVersions = JSON.parse(row.ruleset_versions_json)
      check(
        Array.isArray(attestedVersions) &&
        attestedVersions.length === liveNorm.versions.length &&
        attestedVersions.every((av, i) =>
          av.id === liveNorm.versions[i].id &&
          av.enforcement === liveNorm.versions[i].enforcement &&
          av.updatedAt === liveNorm.versions[i].updatedAt &&
          av.rulesDigest === liveNorm.versions[i].rulesDigest
        ),
        `Live GitHub Ruleset version list drifted from attested versions before ${phase}`,
        'BYPASS_VERIFICATION_CHANGED'
      )

      if (typeof assertVerifierActive === 'function') {
        assertVerifierActive({
          verifier: row.verifier,
          verifierDigest: row.verifier_digest,
          verificationId: row.verification_id
        })
      }

      const upd = this.db.prepare(`
        UPDATE ruleset_bypass_verifications
        SET consumed_at = ?, consumed_by = ?
        WHERE verification_id = ? AND consumed_at IS NULL
      `).run(nowIso, String(consumedBy), row.verification_id)
      check(
        Number(upd.changes) === 1,
        `Ruleset verification ${row.verification_id} was already consumed (replay rejected)`,
        'BYPASS_VERIFICATION_REPLAYED'
      )

      return {
        verificationId: row.verification_id,
        evidenceNonce: row.evidence_nonce,
        verifier: row.verifier,
        repo: row.repo,
        branch: row.branch,
        prNumber: Number(row.pr_number),
        headSha: row.head_sha,
        baseSha: row.base_sha,
        integrationSha: row.integration_sha,
        attemptId: row.attempt_id,
        phase: row.phase,
        rulesetVersionsDigest: row.ruleset_versions_digest,
        checkedAt: row.checked_at,
        expiresAt: row.expires_at,
        consumedAt: nowIso
      }
    })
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
    leaseRenewIntervalMs = null,
    autoRenewLease = true,
    now = () => new Date().toISOString()
  }) {
    this.env = env
    this.dispatcherOrigin = dispatcherOrigin
    this.identities = identities
    const injectedStore = stateStore || authStore || null
    if (injectedStore) {
      this.stateStore = injectedStore
      this._ownsStateStore = false
    } else if (typeof dbPath === 'string' && dbPath.trim().length > 0) {
      this.stateStore = new SqliteReleaseStateStore(dbPath)
      this._ownsStateStore = true
    } else {
      this.stateStore = null
      this._ownsStateStore = false
    }
    this.authStore = this.stateStore
    this.github = github
    this.cloudflare = cloudflare
    this.billingGuard = billingGuard
    this.smokeRunner = smokeRunner
    this.labAudit = labAudit
    this.lockLeaseMs = lockLeaseMs
    this.autoRenewLease = Boolean(autoRenewLease)
    this.leaseRenewIntervalMs = leaseRenewIntervalMs
    this.now = now
  }

  close() {
    if (this._ownsStateStore && this.stateStore && typeof this.stateStore.close === 'function') {
      this.stateStore.close()
    }
  }

  assertEnabled() {
    const enabled = this.env.RELEASE_DISPATCHER_ENABLED === 'true'
    check(enabled, 'Release dispatcher is disabled by default (set RELEASE_DISPATCHER_ENABLED=true only after independent Sirena review and Owner activation).', 'DISPATCHER_DISABLED')
    check(this.dispatcherOrigin === 'protected-trusted-dispatcher', 'Untrusted dispatcher origin: execution must occur inside protected trusted infrastructure outside submitted PR code.', 'UNTRUSTED_ORIGIN')
    check(
      this.stateStore &&
      this.stateStore.isDurable === true &&
      REQUIRED_STATE_STORE_METHODS.every(m => typeof this.stateStore[m] === 'function'),
      'Enabled release dispatcher requires a shared durable state store (in-memory or ephemeral stores are prohibited).',
      'DURABLE_STATE_REQUIRED'
    )
    check(
      Number.isFinite(this.lockLeaseMs) && this.lockLeaseMs > 0,
      'Valid positive lockLeaseMs is required',
      'INVALID_LOCK'
    )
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
   * bound to exact repo, PR, head SHA, base branch, pinned base SHA, tested integration SHA,
   * target, artifact digest, ordered plan, and rollback plan.
   */
  async issueAuthorization({
    approverCredential,
    repo,
    prNumber,
    headSha,
    baseBranch,
    baseSha,
    integrationSha,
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
    check(SHA40_RE.test(baseSha || ''), 'Full 40-character baseSha required to pin tested base branch state', 'INVALID_BASE_SHA')
    check(SHA40_RE.test(integrationSha || ''), 'Full 40-character integrationSha required to pin tested integration commit', 'INVALID_INTEGRATION_SHA')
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
    check(pr.baseSha === baseSha, `PR base SHA mismatch (expected ${baseSha}, live ${pr.baseSha})`, 'BASE_DRIFT')
    check(pr.integrationSha === integrationSha, `PR integration SHA mismatch (expected ${integrationSha}, live ${pr.integrationSha})`, 'INTEGRATION_DRIFT')
    check(pr.mergeable === true, 'PR must be cleanly mergeable on pinned base before authorization', 'PR_NOT_MERGEABLE')
    if (typeof this.github.getBranchHead === 'function') {
      const liveBaseHead = await this.github.getBranchHead({ repo, branch: baseBranch })
      check(liveBaseHead === baseSha, `Live ${baseBranch} ref SHA does not match pinned baseSha`, 'BASE_DRIFT')
    }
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
      baseSha,
      integrationSha,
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
   * Independent authorized reviewer (approver role, outside runner) records
   * live zero-bypass GitHub Ruleset verification evidence bound to exact
   * repo, branch, ruleset versions, PR/head/base/integration SHAs, attemptId,
   * and phase without expanding runner GitHub permissions.
   */
  async recordRulesetVerification({
    approverCredential,
    repo,
    branch,
    prNumber,
    headSha,
    baseSha,
    integrationSha,
    attemptId,
    phase,
    rulesetVersions,
    enforced,
    bypassCount,
    bypassActors,
    checkedAt,
    expiresAt,
    evidenceNonce
  }) {
    this.assertEnabled()
    const verifier = this.authenticateActor(approverCredential, 'approver')
    if (this.github && typeof this.github.getPullRequest === 'function' && repo === 'rebelventures/rblvnt' && Number.isInteger(prNumber) && prNumber > 0) {
      const pr = await this.github.getPullRequest({ repo, prNumber })
      if (pr && pr.author) {
        check(
          pr.author !== verifier.actor,
          'Self-verification prohibited: PR author cannot attest zero-bypass ruleset verification for own PR',
          'SELF_APPROVAL'
        )
      }
    }
    check(
      typeof this.stateStore?.recordRulesetVerification === 'function',
      'Durable state store does not support ruleset verification persistence',
      'DURABLE_STATE_REQUIRED'
    )
    return this.stateStore.recordRulesetVerification({
      verifier: verifier.actor,
      verifierDigest: verifier.digest,
      repo,
      branch,
      prNumber,
      headSha,
      baseSha,
      integrationSha,
      attemptId,
      phase,
      rulesetVersions,
      enforced,
      bypassCount,
      bypassActors,
      checkedAt,
      expiresAt,
      evidenceNonce
    }, this.now())
  }

  /**
   * Enforces #129 zero-bypass protection fail-closed:
   * - Direct visible empty bypass_actors -> passes directly.
   * - Direct visible non-empty or invalid bypass_actors -> unconditionally rejected (BYPASS_DETECTED).
   * - Redacted bypass_actors (GitHub non-admin reader restriction per #549) -> requires
   *   and atomically consumes one fresh, unexpired, single-use independent approver
   *   verification bound to exact repo, branch, live ruleset versions, PR/head/base/integration,
   *   attemptId, and phase.
   */
  verifyBranchProtectionZeroBypass({
    protection,
    repo,
    branch,
    prNumber,
    headSha,
    baseSha,
    integrationSha,
    attemptId,
    phase,
    prAuthor = null,
    requestor = null
  }) {
    check(protection && protection.enforced === true, `Branch protection (#129) must be enforced before ${phase}`, 'UNPROTECTED_BRANCH')

    const visibility = protection.bypassActorsVisibility
    if (visibility === 'visible_nonempty' || (protection.visibleBypassCount ?? 0) > 0 || visibility === 'invalid') {
      check(false, `Branch protection bypasses are prohibited (#129) before ${phase}`, 'BYPASS_DETECTED')
    }

    if (visibility === 'visible' || visibility === undefined) {
      check((protection.bypassCount ?? 1) === 0, `Branch protection bypasses are prohibited (#129) before ${phase}`, 'BYPASS_DETECTED')
      return { mode: 'direct_visible', verified: true, phase, branch }
    }

    if (visibility === 'redacted') {
      check(
        protection.rulesetVersionsComplete === true && Array.isArray(protection.rulesetVersions) && protection.rulesetVersions.length > 0,
        `Cannot verify redacted bypass_actors before ${phase}: live GitHub Ruleset version metadata (id/updatedAt/rulesDigest) is incomplete`,
        'RULESET_VERSION_UNVERIFIED'
      )
      check(
        typeof this.stateStore?.consumeRulesetVerification === 'function',
        `Independent zero-bypass ruleset verification required before ${phase}`,
        'BYPASS_VERIFICATION_MISSING'
      )
      const consumed = this.stateStore.consumeRulesetVerification({
        repo,
        branch,
        prNumber,
        headSha,
        baseSha,
        integrationSha,
        attemptId,
        phase,
        liveRulesetVersions: protection.rulesetVersions,
        nowIso: this.now(),
        consumedBy: `${requestor?.actor || 'runner'}:${phase}`,
        assertVerifierActive: ({ verifier, verifierDigest }) => {
          const entry = this.identities.find(id => safeDigestEqual(id.credentialDigest, verifierDigest))
          check(entry, `Ruleset verifier identity ${verifier} is unknown or expired`, 'AUTH_FAILED')
          check(!entry.revoked, `Ruleset verifier identity ${entry.actor} has been revoked`, 'ACTOR_REVOKED')
          check(entry.role === 'approver', `Ruleset verifier ${entry.actor} does not hold approver role`, 'FORBIDDEN_ROLE')
          check(entry.actor === verifier, 'Ruleset verifier identity mismatch', 'BYPASS_VERIFICATION_INVALID')
          if (prAuthor) {
            check(prAuthor !== entry.actor, 'Self-verification prohibited: PR author cannot verify own release rulesets', 'SELF_APPROVAL')
          }
          if (requestor?.actor) {
            check(requestor.actor !== entry.actor, 'Requestor cannot self-verify zero-bypass rulesets', 'SELF_APPROVAL')
          }
          if (requestor?.digest) {
            check(!safeDigestEqual(requestor.digest, verifierDigest), 'Shared credentials between requestor and ruleset verifier are prohibited', 'SHARED_CREDENTIAL')
          }
        }
      })
      return {
        mode: 'independent_reviewer_attested',
        verified: true,
        verificationId: consumed.verificationId,
        verifier: consumed.verifier,
        phase: consumed.phase,
        branch: consumed.branch,
        checkedAt: consumed.checkedAt,
        rulesetVersionsDigest: consumed.rulesetVersionsDigest
      }
    }

    check(false, `Branch protection bypasses are prohibited (#129) before ${phase}`, 'BYPASS_DETECTED')
  }

  /**
   * Repeats FULL live revalidation of active lock lease, durable authorization state,
   * PR state/SHA/base/baseSha/integrationSha (accounting for expected post-merge transitions),
   * independent exact-head approval, #129 zero-bypass branch protections, required trusted
   * CI checks pinned to exact headSha + baseSha + integrationSha, #221 zero-cost billing
   * guard, and cryptographic request binding.
   */
  async _verifyLivePreconditions(auth, request, requestor, lock, { phase = 'preflight', priorSteps = [], attemptId = null } = {}) {
    this.stateStore.verifyLocks({
      lockToken: lock.lockToken,
      resourceKeys: lock.resourceKeys,
      authorizationId: auth.authorizationId,
      nowIso: this.now()
    })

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
      baseSha: request.baseSha,
      integrationSha: request.integrationSha,
      targetEnv: request.targetEnv,
      artifactDigest: request.artifactDigest,
      orderedPlan: requestedPlan,
      rollbackPlan: requestedRollback
    })
    check(
      safeDigestEqual(requestedBinding, liveAuth.bindingDigest),
      'Request parameters drifted from authorized binding (target, plan, SHA, base/integration, artifact, or rollback mismatch)',
      'BINDING_MISMATCH'
    )

    const mergeStep = priorSteps.find(s => s.action === 'merge_pr' && s.ok)
    const pr = await this.github.getPullRequest({ repo: liveAuth.repo, prNumber: liveAuth.prNumber })
    check(pr, 'Pull request could not be fetched from GitHub', 'PR_NOT_FOUND')
    check(!pr.draft, 'Draft PRs cannot be released', 'PR_DRAFT')
    check(pr.headSha === liveAuth.headSha, `Head SHA drift detected before ${phase} (expected ${liveAuth.headSha}, live ${pr.headSha})`, 'STALE_SHA')
    check(pr.baseBranch === liveAuth.baseBranch, `Base branch drift detected before ${phase}`, 'BASE_MISMATCH')
    check(pr.baseSha === liveAuth.baseSha, `Base branch SHA drift detected before ${phase} (expected ${liveAuth.baseSha}, live ${pr.baseSha})`, 'BASE_DRIFT')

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
      check(
        pr.integrationSha === liveAuth.integrationSha,
        `Intended integration commit drift detected before ${phase} (expected ${liveAuth.integrationSha}, live ${pr.integrationSha})`,
        'INTEGRATION_DRIFT'
      )
      check(pr.mergeable === true, `PR is no longer mergeable before ${phase}`, 'PR_NOT_MERGEABLE')
      if (typeof this.github.getBranchHead === 'function') {
        const liveBaseHead = await this.github.getBranchHead({ repo: liveAuth.repo, branch: liveAuth.baseBranch })
        check(
          liveBaseHead === liveAuth.baseSha,
          `Live ${liveAuth.baseBranch} branch head drifted before ${phase} (expected ${liveAuth.baseSha}, live ${liveBaseHead})`,
          'BASE_DRIFT'
        )
      }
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

    // Live #129 enforced branch protections with zero bypasses (direct or independently verified when redacted).
    const protection = await this.github.getBranchProtection({ repo: liveAuth.repo, branch: liveAuth.baseBranch })
    const bypassVerification = this.verifyBranchProtectionZeroBypass({
      protection,
      repo: liveAuth.repo,
      branch: liveAuth.baseBranch,
      prNumber: liveAuth.prNumber,
      headSha: liveAuth.headSha,
      baseSha: liveAuth.baseSha,
      integrationSha: liveAuth.integrationSha,
      attemptId: attemptId || liveAuth.authorizationId,
      phase,
      prAuthor: pr.author,
      requestor
    })

    // Live required trusted CI checks pinned to exact headSha + baseSha + integrationSha.
    const requiredChecks = new Set([liveAuth.baseBranch === 'rblvnt.agents' ? 'worker-tests' : 'main-tests'])
    for (const s of liveAuth.orderedPlan) {
      if (s.requiredCheck) requiredChecks.add(s.requiredCheck)
    }
    const checks = await this.github.getChecks({
      repo: liveAuth.repo,
      sha: liveAuth.headSha,
      baseBranch: liveAuth.baseBranch,
      baseSha: liveAuth.baseSha,
      integrationSha: liveAuth.integrationSha,
      prNumber: liveAuth.prNumber
    })
    const checkSummary = []
    for (const name of requiredChecks) {
      const candidates = (checks || []).filter(c => c.name === name && c.trusted === true)
      const green = candidates.find(c => c.status === 'completed' && c.conclusion === 'success')
      check(green, `Required trusted CI check not green before ${phase}: ${name}`, 'CI_FAILED')
      const pinned = candidates.find(
        c =>
          c.status === 'completed' &&
          c.conclusion === 'success' &&
          c.headSha === liveAuth.headSha &&
          c.baseSha === liveAuth.baseSha &&
          c.integrationSha === liveAuth.integrationSha
      )
      check(
        pinned,
        `Required trusted CI check does not match pinned headSha/baseSha/integrationSha before ${phase}: ${name}`,
        'CI_INTEGRATION_MISMATCH'
      )
      checkSummary.push({
        name: pinned.name,
        conclusion: pinned.conclusion,
        runId: pinned.runId,
        headSha: pinned.headSha,
        baseSha: pinned.baseSha,
        integrationSha: pinned.integrationSha
      })
    }

    // Live #221 fail-closed zero-cost billing guard.
    const billing = await this.billingGuard.verify({
      repo: liveAuth.repo,
      headSha: liveAuth.headSha,
      baseSha: liveAuth.baseSha,
      integrationSha: liveAuth.integrationSha,
      targetEnv: liveAuth.targetEnv,
      phase
    })
    check(
      billing && billing.passed === true && billing.estimatedMonthlyCostUsd === 0 && billing.paidTriggersDisabled === true,
      `Billing safeguard (#221) failed closed before ${phase}: ${billing?.reason || 'unverified zero-cost state'}`,
      'BILLING_GUARD_FAILED'
    )

    // Re-confirm authorization TTL and active lock ownership after async checks.
    check(Date.parse(liveAuth.expiresAt) > Date.parse(this.now()), `Release authorization expired during ${phase} verification`, 'AUTH_EXPIRED')
    this.stateStore.verifyLocks({
      lockToken: lock.lockToken,
      resourceKeys: lock.resourceKeys,
      authorizationId: auth.authorizationId,
      nowIso: this.now()
    })

    return { pr, checkSummary, billing, bypassVerification }
  }

  /**
   * Steve requests execution using his revocable requestor identity.
   * Requires a shared durable state store, acquires fenced cross-target locks with
   * active lease renewal & expiry detection, verifies all live preconditions pinned to
   * exact headSha/baseSha/integrationSha, atomically consumes the single-use authorization,
   * repeats FULL live revalidation before every step, requires actual returned receipts,
   * enforces per-action lease verification during rollback while preserving all partial
   * receipts on any rollback or receipt failure, and logs a complete Lab audit record.
   */
  async executeRelease(request) {
    this.assertEnabled()
    const requestor = this.authenticateActor(request.requestorCredential, 'requestor')
    const auth = this.stateStore.get(request.authorizationId)
    check(auth, 'Unknown release authorization', 'AUTH_NOT_FOUND')
    check(!auth.revokedAt, 'Release authorization has been revoked', 'AUTH_REVOKED')
    check(!auth.consumedAt, 'Release authorization has already been used (replay rejected)', 'AUTH_REPLAY')
    check(Date.parse(auth.expiresAt) > Date.parse(this.now()), 'Release authorization has expired', 'AUTH_EXPIRED')

    const attemptId = request.attemptId !== undefined && request.attemptId !== null
      ? String(request.attemptId).trim()
      : auth.authorizationId
    check(RECEIPT_ID_RE.test(attemptId), 'Invalid attemptId format', 'BYPASS_VERIFICATION_INVALID')
    const rollbackAttemptId = request.rollbackAttemptId !== undefined && request.rollbackAttemptId !== null
      ? String(request.rollbackAttemptId).trim()
      : attemptId
    check(RECEIPT_ID_RE.test(rollbackAttemptId), 'Invalid rollbackAttemptId format', 'BYPASS_VERIFICATION_INVALID')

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
    const partialReceipts = []
    const bypassVerifications = []
    const mutatedActions = new Set()
    let workerReceipt = null
    let workerIntentId = null
    let previousWorkerGitSha = null
    let mergeReceipt = null
    let deployedSha = null
    let smokeResult = null
    let rollbackResult = null
    let checks = []
    let finalStatus = 'failed'
    let leaseRenewals = 0
    let heartbeatError = null
    let heartbeatTimer = null
    const previousWorkerVersionId =
      auth.rollbackPlan.find(rb => rb.action === 'rollback_worker')?.previousVersionOrSha || null

    const renewActiveLease = () => {
      if (heartbeatError) throw heartbeatError
      const renewed = this.stateStore.renewLocks({
        lockToken: lock.lockToken,
        resourceKeys: lock.resourceKeys,
        authorizationId: auth.authorizationId,
        nowIso: this.now(),
        leaseMs: this.lockLeaseMs
      })
      lock.expiresAtMs = renewed.expiresAtMs
      leaseRenewals += 1
      return renewed
    }

    const assertLeaseAlive = () => {
      if (heartbeatError) throw heartbeatError
      this.stateStore.verifyLocks({
        lockToken: lock.lockToken,
        resourceKeys: lock.resourceKeys,
        authorizationId: auth.authorizationId,
        nowIso: this.now()
      })
    }

    if (this.autoRenewLease) {
      const intervalMs = this.leaseRenewIntervalMs ?? Math.max(50, Math.floor(this.lockLeaseMs / 3))
      if (Number.isFinite(intervalMs) && intervalMs > 0) {
        heartbeatTimer = setInterval(() => {
          try {
            renewActiveLease()
          } catch (err) {
            heartbeatError = err
            clearInterval(heartbeatTimer)
            heartbeatTimer = null
          }
        }, intervalMs)
        if (typeof heartbeatTimer.unref === 'function') heartbeatTimer.unref()
      }
    }

    try {
      const pre = await this._verifyLivePreconditions(auth, request, requestor, lock, {
        phase: 'preflight',
        priorSteps: stepResults,
        attemptId
      })
      checks = pre.checkSummary
      if (pre.bypassVerification?.verificationId) bypassVerifications.push(pre.bypassVerification)

      assertLeaseAlive()
      // Durable conditional consume inside SQLite IMMEDIATE transaction before any mutation.
      this.stateStore.consume(auth.authorizationId, requestor.actor, this.now())

      for (const step of auth.orderedPlan) {
        renewActiveLease()

        if (step.action !== 'smoke_check') {
          const stepPre = await this._verifyLivePreconditions(auth, request, requestor, lock, {
            phase: step.action,
            priorSteps: stepResults,
            attemptId
          })
          checks = stepPre.checkSummary
          if (stepPre.bypassVerification?.verificationId) bypassVerifications.push(stepPre.bypassVerification)
          // Re-verify active lease immediately after the last async precondition check
          assertLeaseAlive()
        }

        if (step.action === 'deploy_worker') {
          let scoped
          try {
            scoped = await this.cloudflare.deployWorker({
              authorizationId: auth.authorizationId,
              repo: auth.repo,
              baseBranch: auth.baseBranch,
              workerName: step.target,
              previousVersionId: previousWorkerVersionId,
              headSha: auth.headSha,
              baseSha: auth.baseSha,
              integrationSha: auth.integrationSha,
              artifactDigest: auth.artifactDigest,
              fenceToken: lock.fenceToken,
              scope: 'worker_deploy_only'
            })
          } catch (deployErr) {
            if (typeof deployErr?.intentId === 'string') workerIntentId = deployErr.intentId
            if (typeof deployErr?.previousGitSha === 'string') previousWorkerGitSha = deployErr.previousGitSha
            if (deployErr?.trafficSwitched === true || deployErr?.mutated === true) {
              mutatedActions.add('deploy_worker')
            }
            if (
              deployErr?.trafficSwitched === true ||
              deployErr?.mutated === true ||
              deployErr?.versionId ||
              deployErr?.intentId ||
              deployErr?.requiresManualIntervention === true
            ) {
              partialReceipts.push({
                action: step.action,
                target: step.target,
                versionId: typeof deployErr.versionId === 'string' ? deployErr.versionId : null,
                intentId: typeof deployErr.intentId === 'string' ? deployErr.intentId : null,
                deployedSha: typeof deployErr.deployedSha === 'string' ? deployErr.deployedSha : null,
                trafficSwitched: Boolean(deployErr.trafficSwitched),
                ...(deployErr.observedActiveVersionId ? { observedActiveVersionId: deployErr.observedActiveVersionId } : {}),
                ...(deployErr.alert ? { alert: deployErr.alert } : {}),
                error: deployErr.message
              })
            }
            throw deployErr
          }
          if (typeof scoped?.intentId === 'string') workerIntentId = scoped.intentId
          if (typeof scoped?.previousGitSha === 'string') previousWorkerGitSha = scoped.previousGitSha
          const hasValidVersion = Boolean(scoped && typeof scoped.versionId === 'string' && RECEIPT_ID_RE.test(scoped.versionId.trim()))
          const hasValidSha = Boolean(scoped && typeof scoped.deployedSha === 'string' && SHA40_RE.test(scoped.deployedSha))
          // Mark deploy_worker as mutated BEFORE health/receipt checks whenever a version
          // was uploaded/activated or traffic switched so automatic recovery ALWAYS executes.
          if (hasValidVersion || scoped?.trafficSwitched === true) {
            mutatedActions.add('deploy_worker')
          }
          if (!hasValidVersion || !hasValidSha || scoped.deployedSha !== auth.headSha) {
            partialReceipts.push({
              action: step.action,
              target: step.target,
              versionId: hasValidVersion ? scoped.versionId.trim() : null,
              ...(typeof scoped?.intentId === 'string' ? { intentId: scoped.intentId } : {}),
              deployedSha: typeof scoped?.deployedSha === 'string' ? scoped.deployedSha : null,
              ...(scoped?.trafficSwitched === true ? { trafficSwitched: true } : {}),
              ...(scoped?.healthStatus != null ? { healthStatus: scoped.healthStatus } : {})
            })
          }
          check(hasValidVersion, 'Worker deployment receipt missing required versionId', 'MISSING_RECEIPT')
          check(hasValidSha, 'Worker deployment receipt missing actual 40-character deployedSha', 'MISSING_RECEIPT')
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
          assertLeaseAlive()
        } else if (step.action === 'merge_pr') {
          const merged = await this.github.mergePullRequest({
            repo: auth.repo,
            prNumber: auth.prNumber,
            expectedBaseBranch: auth.baseBranch,
            expectedHeadSha: auth.headSha,
            expectedBaseSha: auth.baseSha,
            expectedIntegrationSha: auth.integrationSha,
            fenceToken: lock.fenceToken,
            scope: 'repo_pr_merge_only'
          })
          const hasValidMerge = Boolean(merged && merged.merged === true && typeof merged.mergeSha === 'string' && SHA40_RE.test(merged.mergeSha))
          if (!hasValidMerge) {
            partialReceipts.push({
              action: step.action,
              target: step.target,
              merged: Boolean(merged?.merged),
              mergeSha: typeof merged?.mergeSha === 'string' ? merged.mergeSha : null
            })
          }
          check(
            hasValidMerge,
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
          assertLeaseAlive()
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
            expectedSha: expectedPublishedSha,
            fenceToken: lock.fenceToken
          })
          const hasValidUrl = Boolean(verified && verified.ok === true && typeof verified.url === 'string' && verified.url.startsWith('https://'))
          const hasValidSha = Boolean(verified && typeof verified.deployedSha === 'string' && SHA40_RE.test(verified.deployedSha))
          if (!hasValidUrl || !hasValidSha || verified.deployedSha !== expectedPublishedSha) {
            partialReceipts.push({
              action: step.action,
              target: step.target,
              ok: Boolean(verified?.ok),
              url: typeof verified?.url === 'string' ? verified.url : null,
              deployedSha: typeof verified?.deployedSha === 'string' ? verified.deployedSha : null
            })
          }
          check(hasValidUrl, 'GitHub Pages publication verification failed or missing HTTPS URL receipt', 'PAGES_VERIFY_FAILED')
          check(hasValidSha, 'GitHub Pages verification receipt missing actual 40-character deployedSha', 'MISSING_RECEIPT')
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
          assertLeaseAlive()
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
            workerDeployedSha: workerReceipt?.deployedSha || null,
            headSha: auth.headSha,
            workerVersionId: workerReceipt?.versionId || null,
            mergeSha: mergeReceipt?.mergeSha || null,
            fenceToken: lock.fenceToken
          })
          stepResults.push({
            action: step.action,
            target: step.target,
            ok: Boolean(smokeResult?.ok),
            deployedSha: verifiedTargetSha,
            detail: smokeResult?.detail || ''
          })
          assertLeaseAlive()
          if (!smokeResult?.ok) {
            rollbackResult = await this._executeRollback(auth, {
              reason: 'smoke_check_failed',
              mutatedActions,
              failedWorkerVersionId: workerReceipt?.versionId || null,
              workerIntentId,
              previousWorkerGitSha,
              mergeSha: mergeReceipt?.mergeSha || null,
              attemptId: rollbackAttemptId,
              requestorActor: requestor.actor,
              requestorDigest: requestor.digest,
              fenceToken: lock.fenceToken,
              ensureLease: renewActiveLease,
              verifyLease: assertLeaseAlive
            })
            if (!rollbackResult.ok) {
              const rbFailure = new Error(
                rollbackResult.leaseExpired
                  ? 'Rollback aborted after lock lease expiry; partial receipts preserved for manual intervention'
                  : `Rollback failed after smoke_check_failed: ${rollbackResult.error || 'incomplete rollback receipts'}`
              )
              rbFailure.code = rollbackResult.leaseExpired ? 'LOCK_LEASE_EXPIRED' : 'ROLLBACK_FAILED'
              rbFailure.rollback = rollbackResult
              rbFailure.requiresManualIntervention = true
              throw rbFailure
            }
            finalStatus = 'rolled_back'
            break
          }
        }
      }

      assertLeaseAlive()
      if (finalStatus !== 'rolled_back') finalStatus = 'succeeded'

      const auditRecord = {
        actor: requestor.actor,
        approver: auth.issuer,
        authorizationId: auth.authorizationId,
        attemptId,
        repo: auth.repo,
        prNumber: auth.prNumber,
        headSha: auth.headSha,
        baseBranch: auth.baseBranch,
        baseSha: auth.baseSha,
        integrationSha: auth.integrationSha,
        deployedSha,
        workerVersionId: workerReceipt?.versionId || null,
        mergeSha: mergeReceipt?.mergeSha || null,
        targetEnv: auth.targetEnv,
        locks: lock.resourceKeys,
        fenceToken: lock.fenceToken,
        leaseRenewals,
        checks,
        bypassVerifications,
        steps: stepResults,
        partialReceipts,
        smoke: smokeResult,
        rollback: rollbackResult,
        requiresManualIntervention: false,
        status: finalStatus,
        timestamp: this.now()
      }
      if (this.labAudit) await this.labAudit.record(auditRecord)
      return auditRecord
    } catch (err) {
      let leaseLost = err.code === 'LOCK_LEASE_EXPIRED' || Boolean(rollbackResult?.leaseExpired)
      if (mutatedActions.size > 0 && !rollbackResult) {
        if (leaseLost) {
          rollbackResult = {
            triggered: false,
            ok: false,
            skipped: true,
            reason: 'LOCK_LEASE_EXPIRED',
            abortedReason: 'LOCK_LEASE_EXPIRED',
            leaseExpired: true,
            requiresManualIntervention: true,
            mutatedActions: [...mutatedActions],
            actions: [],
            pendingActions: auth.rollbackPlan
              .filter(rb => (rb.action === 'rollback_worker' && mutatedActions.has('deploy_worker')) || (rb.action === 'revert_pr' && mutatedActions.has('merge_pr')))
              .map(rb => ({ action: rb.action, target: rb.target, previousVersionOrSha: rb.previousVersionOrSha, status: 'skipped_lease_expired' }))
          }
        } else {
          const failedWorkerVersionId =
            workerReceipt?.versionId ||
            partialReceipts.find(p => p.action === 'deploy_worker' && p.versionId)?.versionId ||
            null
          rollbackResult = await this._executeRollback(auth, {
            reason: err.code || 'MID_FLIGHT_ABORT',
            mutatedActions,
            failedWorkerVersionId,
            workerIntentId,
            previousWorkerGitSha,
            mergeSha: mergeReceipt?.mergeSha || null,
            attemptId: rollbackAttemptId,
            requestorActor: requestor.actor,
            requestorDigest: requestor.digest,
            fenceToken: lock.fenceToken,
            ensureLease: renewActiveLease,
            verifyLease: assertLeaseAlive
          })
          if (rollbackResult.leaseExpired) {
            leaseLost = true
            err.leaseExpired = true
          }
        }
      }

      if (rollbackResult) {
        err.rollback = rollbackResult
      }
      if (partialReceipts.length > 0) {
        err.partialReceipts = partialReceipts
      }

      const requiresManualIntervention = Boolean(
        err.requiresManualIntervention === true ||
        (leaseLost && mutatedActions.size > 0) ||
        (rollbackResult && rollbackResult.ok !== true)
      )
      err.requiresManualIntervention = requiresManualIntervention

      let failureStatus = 'rejected'
      if (rollbackResult) {
        if (rollbackResult.triggered === false && leaseLost) {
          failureStatus = 'aborted_lease_expired'
        } else if (rollbackResult.leaseExpired) {
          failureStatus = 'rollback_aborted_lease_expired'
        } else if (rollbackResult.ok === true) {
          failureStatus = 'rejected_rolled_back'
        } else {
          failureStatus = rollbackResult.reason === 'smoke_check_failed' ? 'rollback_failed' : 'rejected_rollback_failed'
        }
      } else if (leaseLost) {
        failureStatus = 'aborted_lease_expired'
      } else if (requiresManualIntervention) {
        failureStatus = 'manual_recovery_required'
      }

      const recordedWorkerVersionId =
        workerReceipt?.versionId ||
        partialReceipts.find(p => p.action === 'deploy_worker' && p.versionId)?.versionId ||
        null

      if (this.labAudit) {
        await this.labAudit.record({
          actor: requestor.actor,
          approver: auth.issuer,
          authorizationId: auth.authorizationId,
          attemptId,
          repo: auth.repo,
          prNumber: auth.prNumber,
          headSha: auth.headSha,
          baseBranch: auth.baseBranch,
          baseSha: auth.baseSha,
          integrationSha: auth.integrationSha,
          deployedSha,
          workerVersionId: recordedWorkerVersionId,
          mergeSha: mergeReceipt?.mergeSha || null,
          targetEnv: auth.targetEnv,
          locks: lock.resourceKeys,
          fenceToken: lock.fenceToken,
          leaseRenewals,
          checks,
          bypassVerifications,
          steps: stepResults,
          partialReceipts,
          smoke: smokeResult,
          rollback: rollbackResult,
          requiresManualIntervention,
          ...(err.alert ? { alert: err.alert } : {}),
          status: failureStatus,
          errorCode: err.code || 'ERROR',
          error: err.message,
          timestamp: this.now()
        })
      }
      throw err
    } finally {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer)
        heartbeatTimer = null
      }
      this.stateStore.releaseLocks(lock.lockToken)
    }
  }

  /**
   * Executes preauthorized rollback actions sequentially, verifying and renewing the active
   * lock lease before and after EVERY individual rollback action, and always preserving
   * partial receipts and unattempted pendingActions on lease expiry, provider throw, or
   * invalid/missing rollback receipts.
   */
  async _executeRollback(auth, {
    reason = 'smoke_check_failed',
    mutatedActions = null,
    failedWorkerVersionId = null,
    workerIntentId = null,
    previousWorkerGitSha = null,
    mergeSha = null,
    attemptId = null,
    requestorActor = null,
    requestorDigest = null,
    fenceToken = null,
    ensureLease = null,
    verifyLease = null
  } = {}) {
    const applicable = auth.rollbackPlan.filter(rb => {
      if (rb.action === 'rollback_worker') return !mutatedActions || mutatedActions.has('deploy_worker')
      if (rb.action === 'revert_pr') return !mutatedActions || mutatedActions.has('merge_pr')
      return false
    })

    const actions = []
    let leaseExpired = false
    let abortedReason = null
    let lastError = null

    for (let i = 0; i < applicable.length; i++) {
      const rb = applicable[i]
      if (ensureLease) {
        try {
          ensureLease()
        } catch (leaseErr) {
          leaseExpired = leaseErr.code === 'LOCK_LEASE_EXPIRED'
          abortedReason = leaseErr.code || 'LOCK_LEASE_EXPIRED'
          const pendingActions = applicable.slice(i).map(p => ({
            action: p.action,
            target: p.target,
            previousVersionOrSha: p.previousVersionOrSha,
            status: 'skipped_lease_expired'
          }))
          return {
            triggered: actions.length > 0,
            ok: false,
            ...(actions.length === 0 ? { skipped: true } : {}),
            reason,
            abortedReason,
            leaseExpired: true,
            requiresManualIntervention: true,
            error: leaseErr.message,
            actions,
            pendingActions
          }
        }
      }

      try {
        if (rb.action === 'rollback_worker') {
          const res = await this.cloudflare.rollbackWorker({
            workerName: rb.target,
            versionId: rb.previousVersionOrSha,
            failedVersionId: failedWorkerVersionId,
            expectedGitSha: previousWorkerGitSha || auth.baseSha || null,
            failedHeadSha: auth.headSha || null,
            intentId: workerIntentId,
            fenceToken,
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
            ok: receiptOk,
            ...(receiptOk ? {} : { errorCode: 'ROLLBACK_RECEIPT_INVALID', error: 'Worker rollback receipt missing or mismatched restoredVersionId' })
          })
          if (!receiptOk) {
            abortedReason = 'ROLLBACK_RECEIPT_INVALID'
            lastError = 'Worker rollback receipt missing or mismatched restoredVersionId'
          }
        } else if (rb.action === 'revert_pr') {
          const res = await this.github.revertCommit({
            repo: auth.repo,
            baseBranch: auth.baseBranch,
            revertToSha: rb.previousVersionOrSha,
            mergeSha,
            attemptId: attemptId || auth.authorizationId,
            authorizationId: auth.authorizationId,
            requestorActor,
            requestorDigest,
            fenceToken,
            scope: 'repo_pr_merge_only'
          })
          const receiptOk = Boolean(
            res && res.ok === true && typeof res.revertCommitSha === 'string' && SHA40_RE.test(res.revertCommitSha)
          )
          actions.push({
            action: rb.action,
            target: rb.target,
            restored: rb.previousVersionOrSha,
            ...(res?.revertPrNumber ? { revertPrNumber: res.revertPrNumber } : {}),
            ...(res?.bypassVerificationId ? { bypassVerificationId: res.bypassVerificationId } : {}),
            revertCommitSha: res?.revertCommitSha || null,
            ok: receiptOk,
            ...(receiptOk ? {} : { errorCode: 'ROLLBACK_RECEIPT_INVALID', error: 'PR revert receipt missing valid 40-character revertCommitSha' })
          })
          if (!receiptOk) {
            abortedReason = 'ROLLBACK_RECEIPT_INVALID'
            lastError = 'PR revert receipt missing valid 40-character revertCommitSha'
          }
        }
      } catch (rbErr) {
        actions.push({
          action: rb.action,
          target: rb.target,
          restored: rb.previousVersionOrSha,
          ...(rbErr.revertPrNumber ? { revertPrNumber: rbErr.revertPrNumber } : {}),
          ...(rbErr.revertHeadSha ? { revertHeadSha: rbErr.revertHeadSha } : {}),
          ...(rbErr.bypassVerificationErrorCode ? { bypassVerificationErrorCode: rbErr.bypassVerificationErrorCode } : {}),
          ok: false,
          errorCode: rbErr.code || 'ROLLBACK_ACTION_FAILED',
          error: rbErr.message
        })
        const pendingActions = applicable.slice(i + 1).map(p => ({
          action: p.action,
          target: p.target,
          previousVersionOrSha: p.previousVersionOrSha,
          status: 'not_attempted'
        }))
        return {
          triggered: true,
          ok: false,
          reason,
          abortedReason: rbErr.code || 'ROLLBACK_ACTION_FAILED',
          leaseExpired: false,
          requiresManualIntervention: true,
          error: rbErr.message,
          actions,
          pendingActions
        }
      }

      if (verifyLease) {
        try {
          verifyLease()
        } catch (leaseErr) {
          leaseExpired = leaseErr.code === 'LOCK_LEASE_EXPIRED'
          abortedReason = leaseErr.code || 'LOCK_LEASE_EXPIRED'
          const pendingActions = applicable.slice(i + 1).map(p => ({
            action: p.action,
            target: p.target,
            previousVersionOrSha: p.previousVersionOrSha,
            status: 'skipped_lease_expired'
          }))
          return {
            triggered: true,
            ok: false,
            reason,
            abortedReason,
            leaseExpired: true,
            requiresManualIntervention: true,
            error: leaseErr.message,
            actions,
            pendingActions
          }
        }
      }
    }

    const allOk = actions.length === applicable.length && actions.every(a => a.ok === true)
    return {
      triggered: true,
      ok: allOk,
      reason,
      ...(allOk ? {} : { abortedReason: abortedReason || 'ROLLBACK_RECEIPT_INVALID', error: lastError || 'One or more rollback actions failed receipt verification' }),
      leaseExpired,
      requiresManualIntervention: !allOk,
      actions,
      pendingActions: []
    }
  }
}

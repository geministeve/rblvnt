import { createPublicKey, createSign, timingSafeEqual } from 'node:crypto'

export const ALLOWED_RELEASE_REPO = 'rebelventures/rblvnt'
export const ALLOWED_RELEASE_OWNER = 'rebelventures'
export const ALLOWED_WORKER_NAME = 'rblvnt-agents'
export const MAX_GITHUB_APP_JWT_SECONDS = 60
export const MAX_GITHUB_INSTALL_TOKEN_TTL_MS = 65 * 60 * 1000 // GitHub App installation tokens are strictly 1h (5m clock slack)
export const DEFAULT_READER_REFRESH_LEAD_MS = 5 * 60 * 1000 // T-5 min proactive renewal before reads
export const MAX_CLOUDFLARE_TOKEN_TTL_DAYS = 90

export const REQUIRED_GH_MERGE_PERMISSIONS = Object.freeze({
  contents: 'write',
  pull_requests: 'write',
  checks: 'read',
  metadata: 'read',
})

export const REQUIRED_GH_READ_PERMISSIONS = Object.freeze({
  contents: 'read',
  pull_requests: 'read',
  checks: 'read',
  metadata: 'read',
})

/**
 * Exact read-only permission set for the separate RBLVNT Release Reader App
 * (#555/#561: App 6434857 / Installation 198590164 on rebelventures/rblvnt only).
 * Includes Actions: read (intentionally excluded from the Merge/Runner App).
 */
export const REQUIRED_GH_READER_PERMISSIONS = Object.freeze({
  actions: 'read',
  checks: 'read',
  contents: 'read',
  metadata: 'read',
  pull_requests: 'read',
})

export const REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME = 'Individual Workers Editor'

export const ALLOWED_CF_PERMISSION_GROUPS = Object.freeze([
  REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
])

/**
 * Verified individual-Worker resource scope prefix(es) permitted for single-Worker
 * Account API tokens. Any unrecognized/unknown provider scope (e.g.
 * com.cloudflare.unknown.*) stays blocked fail-closed pending official provider
 * schema verification.
 */
export const VERIFIED_CF_WORKER_RESOURCE_SCOPES = Object.freeze([
  'com.cloudflare.edge.worker.script',
])

export const FORBIDDEN_CF_BROAD_RESOURCE_SCOPES = Object.freeze([
  'com.cloudflare.api.account',
  'com.cloudflare.api.account.zone',
  'com.cloudflare.api.user',
  'com.cloudflare.edge.r2.bucket',
  'com.cloudflare.edge.worker.namespace',
])

export const FORBIDDEN_CF_BROAD_PERMISSION_GROUP_NAMES = Object.freeze([
  'Workers Scripts Write',
  'Workers Scripts Read',
  'Workers Admin',
  'Workers Editor',
  'Workers Content Read-Only',
  'Workers Metadata Read-Only',
  'Individual Workers Admin',
  'Individual Workers Content Read-Only',
  'Individual Workers Metadata Read-Only',
  'Workers Namespace Admin',
  'Workers Namespace Editor',
])

export const FORBIDDEN_CF_LEGACY_PERMISSION_GROUP_IDS = Object.freeze([
  'e086da7e2179491d91ee5f35b3ca210a', // Legacy account-wide Workers Scripts Write
  '1a71c399035b4950a1bd1466bbe4f420', // Legacy account-wide Workers Scripts Read
])

export const FORBIDDEN_CF_PROBE_PATHS = Object.freeze([
  Object.freeze({ name: 'billing', path: accountId => `/accounts/${encodeURIComponent(accountId)}/billing/profile` }),
  Object.freeze({ name: 'dns_zones', path: () => '/zones?per_page=1' }),
  Object.freeze({ name: 'd1_admin', path: accountId => `/accounts/${encodeURIComponent(accountId)}/d1/database?per_page=1` }),
  Object.freeze({ name: 'account_tokens', path: accountId => `/accounts/${encodeURIComponent(accountId)}/tokens?per_page=1` }),
  Object.freeze({ name: 'r2_buckets', path: accountId => `/accounts/${encodeURIComponent(accountId)}/r2/buckets?per_page=1` }),
  Object.freeze({ name: 'kv_namespaces', path: accountId => `/accounts/${encodeURIComponent(accountId)}/storage/kv/namespaces?per_page=1` }),
  Object.freeze({ name: 'queues', path: accountId => `/accounts/${encodeURIComponent(accountId)}/queues?per_page=1` }),
])

const FORBIDDEN_CF_BINDING_TYPES = Object.freeze([
  'r2_bucket',
  'kv_namespace',
  'queue',
  'durable_object_namespace',
  'vectorize',
  'hyperdrive',
  'browser',
  'workflow',
  'analytics_engine',
])

function check(ok, message, code = 'CREDENTIAL_POLICY_VIOLATION') {
  if (!ok) {
    const err = new Error(message)
    err.code = code
    throw err
  }
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

/**
 * Verifies two RSA private key PEMs belong to strictly distinct keypairs by
 * comparing their canonical SPKI public key DER encodings.
 */
export function assertDistinctRsaKeyPairs(pemA, pemB, message = 'Runner and Reader GitHub Apps must not share the same RSA private key') {
  const derA = createPublicKey(pemA).export({ type: 'spki', format: 'der' })
  const derB = createPublicKey(pemB).export({ type: 'spki', format: 'der' })
  const identical = derA.length === derB.length && timingSafeEqual(derA, derB)
  check(!identical, message, 'SHARED_CREDENTIAL')
  return true
}

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8')
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

async function readResponseText(res) {
  try {
    return await res.text()
  } catch {
    return ''
  }
}

function parseJsonSafe(text) {
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

const OPAQUE_CF_WORKER_ID_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i
const SINGLE_SEGMENT_TARGET_RE = /^[A-Za-z0-9_-]{1,128}$/

/**
 * Validates the pinned Cloudflare provider schema evidence required for
 * individual-Worker Editor verification. Rejects missing, malformed, wildcarded,
 * account-wide, product-wide, namespace-wide, zone/user-scoped, legacy broad,
 * flat/unrecognized, unknown-schema (e.g. com.cloudflare.unknown.*), or
 * wrong-target (e.g. com.cloudflare.edge.worker.script.unrelated) keys even when
 * the configured pin and token policy agree with each other.
 */
export function validatePinnedCloudflareWorkerSchema({
  accountId,
  workerName,
  permissionGroupId,
  workerResourceKey,
  verifiedTargetWorkerId = null,
  allowOpaqueTargetIdBeforeLiveLookup = false,
}) {
  check(typeof accountId === 'string' && accountId.trim().length > 0, 'Cloudflare accountId required', 'UNVERIFIED_CREDENTIAL_POLICY')
  check(workerName === ALLOWED_WORKER_NAME, `Disallowed Worker target for Cloudflare policy: ${String(workerName)}`, 'INVALID_TARGET')

  const normalizedGroupId = typeof permissionGroupId === 'string' ? permissionGroupId.trim().toLowerCase() : ''
  check(
    normalizedGroupId.length > 0,
    'Pinned Cloudflare Individual Workers Editor permission group ID (cloudflareWorkerEditorPermissionGroupId) is required from live provider evidence',
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    /^[0-9a-f]{32}$/.test(normalizedGroupId),
    'Pinned Cloudflare permission group ID must be a 32-hex provider UUID (got invalid format)',
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    !FORBIDDEN_CF_LEGACY_PERMISSION_GROUP_IDS.includes(normalizedGroupId),
    `Pinned Cloudflare permission group ID ${normalizedGroupId} is a forbidden legacy account-wide permission group`,
    'EXCESSIVE_PRIVILEGE'
  )

  const normalizedResourceKey = typeof workerResourceKey === 'string' ? workerResourceKey.trim() : ''
  check(
    normalizedResourceKey.length > 0,
    'Pinned Cloudflare individual Worker resource key (cloudflareWorkerResourceKey) is required from live provider evidence',
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    !/\s/.test(normalizedResourceKey) && !normalizedResourceKey.includes('*'),
    `Cloudflare Worker resource key must not contain wildcards or whitespace: ${normalizedResourceKey}`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(
    normalizedResourceKey !== 'com.cloudflare.api.account' &&
    normalizedResourceKey !== `com.cloudflare.api.account.${accountId}` &&
    !/^com\.cloudflare\.api\.account\.[^.]+$/i.test(normalizedResourceKey),
    `Cloudflare Worker resource key cannot be an account-wide or product-wide scope: ${normalizedResourceKey}`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(
    !/^com\.cloudflare\.api\.(?:account\.)?zone(?:\.|$)/i.test(normalizedResourceKey) &&
    !/^com\.cloudflare\.api\.user(?:\.|$)/i.test(normalizedResourceKey) &&
    !/^com\.cloudflare\.edge\.r2(?:\.|$)/i.test(normalizedResourceKey) &&
    !/^com\.cloudflare\.edge\.worker\.namespace(?:\.|$)/i.test(normalizedResourceKey),
    `Cloudflare Worker resource key grants disallowed non-individual-Worker scope: ${normalizedResourceKey}`,
    'EXCESSIVE_PRIVILEGE'
  )

  const scopePrefix = VERIFIED_CF_WORKER_RESOURCE_SCOPES.find(prefix => normalizedResourceKey.startsWith(`${prefix}.`))
  check(
    Boolean(scopePrefix),
    `Cloudflare Worker resource key uses unverified or unknown scope schema: ${normalizedResourceKey} (only verified individual-Worker scopes [${VERIFIED_CF_WORKER_RESOURCE_SCOPES.join(', ')}] are permitted)`,
    'UNVERIFIED_CREDENTIAL_POLICY'
  )

  const targetId = normalizedResourceKey.slice(scopePrefix.length + 1)
  check(
    SINGLE_SEGMENT_TARGET_RE.test(targetId),
    `Cloudflare Worker resource key target segment is malformed or multi-segment: ${targetId || '<empty>'}`,
    'EXCESSIVE_PRIVILEGE'
  )

  let targetKind = null
  if (targetId === workerName) {
    targetKind = 'worker_name'
  } else {
    const normalizedVerifiedId = typeof verifiedTargetWorkerId === 'string' ? verifiedTargetWorkerId.trim() : ''
    if (normalizedVerifiedId.length > 0) {
      check(
        OPAQUE_CF_WORKER_ID_RE.test(normalizedVerifiedId),
        'Independently verified Cloudflare live Worker ID has invalid format',
        'UNVERIFIED_CREDENTIAL_POLICY'
      )
      check(
        targetId.toLowerCase() === normalizedVerifiedId.toLowerCase(),
        `Cloudflare Worker resource key target "${targetId}" does not match independently verified live Worker ID for ${workerName}`,
        'EXCESSIVE_PRIVILEGE'
      )
      targetKind = 'verified_worker_id'
    } else if (OPAQUE_CF_WORKER_ID_RE.test(targetId)) {
      check(
        allowOpaqueTargetIdBeforeLiveLookup,
        `Opaque Cloudflare Worker resource target ID "${targetId}" requires independent live Worker metadata verification binding it to ${workerName}`,
        'UNVERIFIED_CREDENTIAL_POLICY'
      )
      targetKind = 'pending_live_worker_id'
    } else {
      check(
        false,
        `Cloudflare Worker resource key target "${targetId}" does not match target Worker "${workerName}"`,
        'EXCESSIVE_PRIVILEGE'
      )
    }
  }

  return {
    permissionGroupId: normalizedGroupId,
    workerResourceKey: normalizedResourceKey,
    scopePrefix,
    targetId,
    targetKind,
  }
}

/**
 * Validates an independent live Cloudflare permission_groups catalog entry
 * (fetched from GET /accounts/{accountId}/tokens/permission_groups using the
 * separate read-only verifier token) to prove that the pinned permission group
 * ID actually represents "Individual Workers Editor" with strictly the verified
 * individual-Worker scope.
 */
export function validateVerifiedCloudflarePermissionGroup({
  verifiedPermissionGroup,
  expectedPermissionGroupId,
  expectedScopePrefix,
}) {
  check(
    verifiedPermissionGroup && typeof verifiedPermissionGroup === 'object',
    'Independent Cloudflare permission_groups catalog entry is required to verify permission group schema',
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  const id = typeof verifiedPermissionGroup.id === 'string' ? verifiedPermissionGroup.id.trim().toLowerCase() : ''
  const name = typeof verifiedPermissionGroup.name === 'string' ? verifiedPermissionGroup.name.trim() : ''
  check(
    id.length > 0 && id === expectedPermissionGroupId,
    `Independent Cloudflare permission_groups entry id mismatch (expected ${expectedPermissionGroupId}, got ${id || '<empty>'})`,
    'CREDENTIAL_POLICY_MISMATCH'
  )
  check(
    !FORBIDDEN_CF_LEGACY_PERMISSION_GROUP_IDS.includes(id) &&
    !FORBIDDEN_CF_BROAD_PERMISSION_GROUP_NAMES.includes(name),
    `Independent Cloudflare permission_groups entry refers to forbidden broad or legacy role: ${name || id}`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(
    name === REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
    `Independent Cloudflare permission_groups entry name must be "${REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME}" (got ${name || '<empty>'})`,
    'EXCESSIVE_PRIVILEGE'
  )
  // Note (#582): Cloudflare defines is_selectable as whether the CALLER can select
  // this permission group when creating a token. A read-only policy verifier should
  // not hold token-creation authority, so is_selectable is treated as informational
  // while exact ID/name/sole-scope and independent deploy policy checks remain mandatory.
  const isSelectable = typeof verifiedPermissionGroup.is_selectable === 'boolean'
    ? verifiedPermissionGroup.is_selectable
    : null
  const scopes = verifiedPermissionGroup.scopes
  check(
    Array.isArray(scopes) && scopes.length === 1 && typeof scopes[0] === 'string',
    'Independent Cloudflare permission_groups entry must declare strictly 1 verified individual-Worker scope',
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  const liveScope = scopes[0].trim()
  check(
    !FORBIDDEN_CF_BROAD_RESOURCE_SCOPES.includes(liveScope),
    `Independent Cloudflare permission_groups entry grants broad non-individual-Worker scope: ${liveScope}`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(
    VERIFIED_CF_WORKER_RESOURCE_SCOPES.includes(liveScope),
    `Independent Cloudflare permission_groups entry declares unverified or unknown scope "${liveScope}"; unknown provider schemas stay blocked pending verification`,
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    liveScope === expectedScopePrefix,
    `Independent Cloudflare permission_groups scope "${liveScope}" does not match pinned Worker resource scope "${expectedScopePrefix}"`,
    'CREDENTIAL_POLICY_MISMATCH'
  )
  return { id, name, scope: liveScope, isSelectable }
}

/**
 * Validates canonical Worker metadata returned by
 * GET /accounts/{accountId}/workers/workers/{workerName}
 * (https://developers.cloudflare.com/api/workers/methods/get/).
 * Enforces exact target Worker name AND canonical opaque Worker ID without
 * relying on /workers/scripts/{workerName}/settings returning tag or id.
 */
export function validateCanonicalCloudflareWorkerMetadata({
  metadataResult,
  expectedWorkerName,
  contextLabel = 'Cloudflare Worker metadata',
}) {
  check(
    metadataResult && typeof metadataResult === 'object' && !Array.isArray(metadataResult),
    `${contextLabel} payload missing`,
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  const liveName = typeof metadataResult.name === 'string' ? metadataResult.name.trim() : ''
  check(
    liveName.length > 0,
    `${contextLabel} for ${expectedWorkerName} missing canonical name`,
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    liveName === expectedWorkerName,
    `${contextLabel} target name mismatch: expected "${expectedWorkerName}", got "${liveName}"`,
    'EXCESSIVE_PRIVILEGE'
  )
  const liveId = typeof metadataResult.id === 'string' ? metadataResult.id.trim() : ''
  check(
    liveId.length > 0,
    `${contextLabel} for ${expectedWorkerName} missing canonical id`,
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    OPAQUE_CF_WORKER_ID_RE.test(liveId),
    `${contextLabel} for ${expectedWorkerName} returned malformed canonical id: ${liveId}`,
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  return { id: liveId, name: liveName }
}

/**
 * Strictly validates a Cloudflare GET /zones?per_page=1 HTTP 200 payload
 * indicating zero visible zones (#588). This is NOT standalone proof of denied
 * permissions and may ONLY be accepted after independent exact Individual
 * Workers Editor policy and target validation have already succeeded.
 */
export function isStrictEmptyCloudflareZonesResponse(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false
  if (body.success !== true) return false
  if (!Array.isArray(body.errors) || body.errors.length !== 0) return false
  if (!Array.isArray(body.result) || body.result.length !== 0) return false
  const info = body.result_info
  if (!info || typeof info !== 'object' || Array.isArray(info)) return false
  if (typeof info.count !== 'number' || info.count !== 0) return false
  if (typeof info.total_count !== 'number' || info.total_count !== 0) return false
  if (info.total_pages !== undefined && (typeof info.total_pages !== 'number' || info.total_pages !== 0)) return false
  return true
}

/**
 * Validates that a Cloudflare Account API token policy object strictly binds
 * the token to ONLY the single pinned existing Worker (rblvnt-agents) on the
 * single pinned account, backed by independent provider permission_groups
 * schema evidence (and independent live Worker ID evidence when an opaque
 * Worker ID is used), with ONLY the exact verified "Individual Workers Editor"
 * permission group ID & name, and ZERO account-wide, product-wide, legacy broad,
 * multi-policy, extra-worker, flat, wrong-target, or unknown-schema scopes.
 */
export function assertCloudflarePolicyBinding({
  policyResult,
  expectedTokenId,
  expectedExpiresOn,
  accountId,
  workerName,
  expectedPermissionGroupId,
  expectedWorkerResourceKey,
  verifiedPermissionGroup,
  verifiedTargetWorkerId = null,
  allowedPermissionGroups = ALLOWED_CF_PERMISSION_GROUPS,
}) {
  check(policyResult && typeof policyResult === 'object', 'Independent Cloudflare token policy payload missing', 'UNVERIFIED_CREDENTIAL_POLICY')
  check(policyResult.id === expectedTokenId, `Cloudflare token ID mismatch in independent policy inspection (expected ${expectedTokenId}, got ${String(policyResult.id)})`, 'CREDENTIAL_POLICY_MISMATCH')
  check(policyResult.status === 'active', `Independent Cloudflare token policy status is not active: ${String(policyResult.status)}`, 'CREDENTIAL_INACTIVE')
  check(policyResult.expires_on === expectedExpiresOn, 'Independent Cloudflare token policy expires_on does not match /accounts/{id}/tokens/verify response', 'CREDENTIAL_POLICY_MISMATCH')

  const pinned = validatePinnedCloudflareWorkerSchema({
    accountId,
    workerName,
    permissionGroupId: expectedPermissionGroupId,
    workerResourceKey: expectedWorkerResourceKey,
    verifiedTargetWorkerId,
    allowOpaqueTargetIdBeforeLiveLookup: false,
  })

  validateVerifiedCloudflarePermissionGroup({
    verifiedPermissionGroup,
    expectedPermissionGroupId: pinned.permissionGroupId,
    expectedScopePrefix: pinned.scopePrefix,
  })

  // Enforce that caller policy allowlist never broadens beyond Individual Workers Editor
  check(
    Array.isArray(allowedPermissionGroups) &&
    allowedPermissionGroups.length === 1 &&
    allowedPermissionGroups[0] === REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
    `Cloudflare deploy token allowlist must permit strictly "${REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME}" only`,
    'EXCESSIVE_PRIVILEGE'
  )

  const policies = policyResult.policies
  check(Array.isArray(policies) && policies.length > 0, 'Cloudflare token policy must declare at least one explicit policy', 'CREDENTIAL_POLICY_MISMATCH')
  check(
    policies.length === 1,
    `Cloudflare deploy token must have strictly 1 policy scoped to ${workerName} (got ${policies.length})`,
    'EXCESSIVE_PRIVILEGE'
  )

  const policy = policies[0]
  check(policy && typeof policy === 'object', 'Invalid Cloudflare policy entry', 'CREDENTIAL_POLICY_MISMATCH')
  check(policy.effect === 'allow', `Unexpected Cloudflare policy effect: ${String(policy.effect)}`, 'CREDENTIAL_POLICY_MISMATCH')

  // Strict single-Worker nested resource verification under com.cloudflare.api.account.<accountId>.
  const accountScopeKey = `com.cloudflare.api.account.${accountId}`
  const resources = policy.resources
  check(resources && typeof resources === 'object' && !Array.isArray(resources), 'Cloudflare policy missing resources map', 'CREDENTIAL_POLICY_MISMATCH')
  const resourceKeys = Object.keys(resources)
  check(resourceKeys.length > 0, 'Cloudflare policy resources map cannot be empty', 'CREDENTIAL_POLICY_MISMATCH')
  check(
    resourceKeys.length === 1,
    `Cloudflare token policy grants multiple resource entries (${resourceKeys.join(', ')}); single Worker scope required`,
    'EXCESSIVE_PRIVILEGE'
  )

  const rk = resourceKeys[0]
  const rv = resources[rk]
  check(
    rk === accountScopeKey,
    `Cloudflare token policy must nest individual Worker scope strictly under ${accountScopeKey} (got ${rk})`,
    'EXCESSIVE_PRIVILEGE'
  )
  if (typeof rv === 'string') {
    check(
      false,
      `Cloudflare token policy grants account-wide or product-wide scope (${rk}: "${rv}"); individual Worker scope required`,
      'EXCESSIVE_PRIVILEGE'
    )
  }
  check(rv && typeof rv === 'object' && !Array.isArray(rv), `Malformed nested Cloudflare resource scope under ${rk}`, 'CREDENTIAL_POLICY_MISMATCH')
  const subKeys = Object.keys(rv)
  check(subKeys.length > 0, `Empty nested resource scope under ${rk}`, 'CREDENTIAL_POLICY_MISMATCH')
  check(
    subKeys.length === 1,
    `Cloudflare token policy grants multiple nested Worker resources (${subKeys.join(', ')}); single Worker ${workerName} required`,
    'EXCESSIVE_PRIVILEGE'
  )
  const sk = subKeys[0]
  check(
    sk === pinned.workerResourceKey,
    `Cloudflare token policy grants disallowed, wrong-target, or unrecognized nested resource scope: ${sk}`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(rv[sk] === '*', `Unexpected Cloudflare nested resource value for ${sk}: ${String(rv[sk])}`, 'CREDENTIAL_POLICY_MISMATCH')

  // Strict single permission_group verification: exact pinned provider ID + canonical Individual Workers Editor name
  const groups = policy.permission_groups
  check(Array.isArray(groups) && groups.length > 0, 'Cloudflare policy missing permission_groups', 'CREDENTIAL_POLICY_MISMATCH')
  check(
    groups.length === 1,
    `Cloudflare token policy must grant strictly 1 permission group (${REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME}), got ${groups.length}`,
    'EXCESSIVE_PRIVILEGE'
  )

  const grp = groups[0]
  check(grp && typeof grp === 'object', 'Invalid Cloudflare permission group entry', 'CREDENTIAL_POLICY_MISMATCH')
  const grpId = typeof grp.id === 'string' ? grp.id.trim().toLowerCase() : ''
  const grpName = typeof grp.name === 'string' ? grp.name.trim() : ''
  check(
    grpId.length > 0,
    'Cloudflare token policy permission_groups entry missing canonical provider id',
    'UNVERIFIED_CREDENTIAL_POLICY'
  )
  check(
    !FORBIDDEN_CF_LEGACY_PERMISSION_GROUP_IDS.includes(grpId) &&
    !FORBIDDEN_CF_BROAD_PERMISSION_GROUP_NAMES.includes(grpName),
    `Cloudflare token policy grants forbidden broad or legacy permission group: ${grpName || grpId}`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(
    grpId === pinned.permissionGroupId,
    `Cloudflare token policy permission group id mismatch (expected pinned ${pinned.permissionGroupId}, got ${grpId})`,
    'EXCESSIVE_PRIVILEGE'
  )
  check(
    grpName === REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME,
    `Cloudflare token policy permission group name must be "${REQUIRED_CF_INDIVIDUAL_WORKER_EDITOR_NAME}" (got ${grpName || '<empty>'})`,
    'EXCESSIVE_PRIVILEGE'
  )
  if (grp.meta && typeof grp.meta.scopes === 'string') {
    const scopeTokens = grp.meta.scopes.split(',').map(s => s.trim()).filter(Boolean)
    check(scopeTokens.length > 0, 'Cloudflare permission group meta.scopes cannot be empty when present', 'UNVERIFIED_CREDENTIAL_POLICY')
    for (const sc of scopeTokens) {
      check(
        !FORBIDDEN_CF_BROAD_RESOURCE_SCOPES.includes(sc),
        `Cloudflare permission group meta.scopes indicates broad non-individual-Worker scope: ${sc}`,
        'EXCESSIVE_PRIVILEGE'
      )
      check(
        sc === pinned.scopePrefix,
        `Cloudflare permission group meta.scopes "${sc}" does not match verified individual-Worker scope "${pinned.scopePrefix}"`,
        'UNVERIFIED_CREDENTIAL_POLICY'
      )
    }
  }
}

/**
 * Generates a short-lived RS256 GitHub App JWT (<= 60s lifetime) using Node's
 * built-in node:crypto signer with zero external dependencies.
 */
export function createGitHubAppJwt({ appId, privateKeyPem, nowSec = Math.floor(Date.now() / 1000), ttlSeconds = MAX_GITHUB_APP_JWT_SECONDS }) {
  check(typeof appId === 'string' || Number.isInteger(appId), 'Valid GitHub App ID required', 'INVALID_APP_CONFIG')
  const iss = String(appId).trim()
  check(/^[0-9]{1,20}$/.test(iss), 'GitHub App ID must be numeric', 'INVALID_APP_CONFIG')
  check(typeof privateKeyPem === 'string' && privateKeyPem.includes('PRIVATE KEY'), 'Valid PEM private key required', 'INVALID_APP_CONFIG')
  check(Number.isInteger(ttlSeconds) && ttlSeconds >= 10 && ttlSeconds <= MAX_GITHUB_APP_JWT_SECONDS, `JWT ttlSeconds must be 10-${MAX_GITHUB_APP_JWT_SECONDS}`, 'INVALID_TTL')

  const header = base64UrlEncode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))
  const payload = base64UrlEncode(JSON.stringify({
    iat: nowSec - 10,
    exp: nowSec + ttlSeconds,
    iss,
  }))
  const signingInput = `${header}.${payload}`
  const signer = createSign('RSA-SHA256')
  signer.update(signingInput)
  signer.end()
  const signature = base64UrlEncode(signer.sign(privateKeyPem))
  return `${signingInput}.${signature}`
}

/**
 * Recursively scrubs known secret values, Authorization headers, Bearer/token patterns,
 * and sensitive credential strings from audit records, logs, and error outputs.
 */
export function redactSecrets(value, secrets = []) {
  const secretList = secrets.filter(s => typeof s === 'string' && s.length >= 8)
  const scrubString = str => {
    let out = str
    for (const s of secretList) {
      if (out.includes(s)) out = out.split(s).join('[REDACTED]')
    }
    out = out.replace(/\b(Bearer|token)\s+[A-Za-z0-9._-]{12,}/gi, '$1 [REDACTED]')
    out = out.replace(/\brblvnt_(?:apr|req|own)_[A-Za-z0-9]{16,}\b/g, '[REDACTED_IDENTITY_TOKEN]')
    out = out.replace(/\b(?:ghs|ghp|gho|ghu|github_pat)_[A-Za-z0-9_]{16,}\b/g, '[REDACTED_GH_TOKEN]')
    const pemBlockRe = new RegExp('-----BEGIN [A-Z0-9 ]+PRIVATE ' + 'KEY-----[\\s\\S]*?-----END [A-Z0-9 ]+PRIVATE ' + 'KEY-----', 'g')
    out = out.replace(pemBlockRe, '[REDACTED_PRIVATE_KEY]')
    return out
  }

  if (typeof value === 'string') return scrubString(value)
  if (Array.isArray(value)) return value.map(v => redactSecrets(v, secretList))
  if (value && typeof value === 'object') {
    const out = {}
    for (const [k, v] of Object.entries(value)) {
      if (/^(?:authorization|cookie|token|secret|credential|privateKey|privateKeyPem|apiKey|password|hmacKeyHex)$/i.test(k)) {
        out[k] = '[REDACTED]'
      } else {
        out[k] = redactSecrets(v, secretList)
      }
    }
    return out
  }
  return value
}

/**
 * Isolated short-lived credential broker running strictly inside the protected
 * trusted runner with independently verified credential policy bindings:
 *
 * - GitHub: verifies pinned App/Installation policy binding via live
 *   GET /app/installations/{id} (owner, app_id, non-suspended, selected-only,
 *   exact-key installation permission ceiling) BEFORE minting a single-repo
 *   installation token with <=65m TTL and mandatory DELETE revocation.
 * - Cloudflare: verifies pinned Account-Owned API token ID + active <=90d via
 *   GET /accounts/{accountId}/tokens/verify (never /user/tokens/verify; zero
 *   user-token fallback), independently inspects live /tokens/permission_groups
 *   and token policies[] via a SEPARATE read-only cloudflarePolicyVerifierToken
 *   to enforce strictly single-Worker "Individual Workers Editor" scope bound
 *   solely to verified provider schema & target rblvnt-agents, runs 7 live
 *   negative-capability 401/403 probes with the deploy token, and confirms $0
 *   target Worker /settings.
 */
export class ScopedCredentialBroker {
  constructor({
    githubAppId = null,
    githubInstallationId = null,
    githubPrivateKeyPem = null,
    githubApiBase = 'https://api.github.com',
    cloudflareApiToken = null,
    cloudflarePolicyVerifierToken = null,
    cloudflareAccountId = null,
    cloudflareApiBase = 'https://api.cloudflare.com/client/v4',
    credentialPolicy = null,
    allowedOrigins = null,
    fetchImpl = globalThis.fetch,
    timeoutMs = 15000,
    now = () => new Date().toISOString(),
  } = {}) {
    this.githubAppId = githubAppId
    this.githubInstallationId = githubInstallationId
    this.githubPrivateKeyPem = githubPrivateKeyPem
    this.githubApiBase = githubApiBase.replace(/\/+$/, '')
    this.cloudflareApiToken = cloudflareApiToken
    this.cloudflarePolicyVerifierToken = cloudflarePolicyVerifierToken
    this.cloudflareAccountId = cloudflareAccountId
    this.cloudflareApiBase = cloudflareApiBase.replace(/\/+$/, '')
    this.credentialPolicy = credentialPolicy
    this.allowedOrigins = new Set(
      allowedOrigins || [
        new URL(this.githubApiBase).origin,
        new URL(this.cloudflareApiBase).origin,
      ]
    )
    this.fetchImpl = fetchImpl
    this.timeoutMs = timeoutMs
    this.now = now
    this._activeSecrets = new Set()
    if (cloudflareApiToken) this._activeSecrets.add(cloudflareApiToken)
    if (cloudflarePolicyVerifierToken) this._activeSecrets.add(cloudflarePolicyVerifierToken)
    if (githubPrivateKeyPem) this._activeSecrets.add(githubPrivateKeyPem)
  }

  _assertAllowedUrl(urlStr) {
    const u = new URL(urlStr)
    const isLocalhost = u.hostname === '127.0.0.1' || u.hostname === 'localhost'
    check(u.protocol === 'https:' || (u.protocol === 'http:' && isLocalhost), `Disallowed protocol for credential call: ${u.protocol}`, 'UNSAFE_URL')
    check(this.allowedOrigins.has(u.origin), `Origin outside credential broker allowlist: ${u.origin}`, 'UNSAFE_URL')
    return u.toString()
  }

  _assertPinnedPolicyObject() {
    check(
      this.credentialPolicy && typeof this.credentialPolicy === 'object',
      'Pinned credentialPolicy binding is required in ScopedCredentialBroker',
      'UNVERIFIED_CREDENTIAL_POLICY'
    )
    check(
      this.credentialPolicy.repo === ALLOWED_RELEASE_REPO,
      `Pinned credentialPolicy.repo must be ${ALLOWED_RELEASE_REPO}`,
      'CREDENTIAL_POLICY_MISMATCH'
    )
    check(
      this.credentialPolicy.workerName === ALLOWED_WORKER_NAME,
      `Pinned credentialPolicy.workerName must be ${ALLOWED_WORKER_NAME}`,
      'CREDENTIAL_POLICY_MISMATCH'
    )
    return this.credentialPolicy
  }

  async _mintGitHubToken({ repo, expectedPermissions }) {
    check(repo === ALLOWED_RELEASE_REPO, `Disallowed repository for GitHub token: ${String(repo)}`, 'INVALID_REPO')
    check(this.githubAppId && this.githubInstallationId && this.githubPrivateKeyPem, 'GitHub App credentials not configured in trusted broker', 'MISSING_CREDENTIAL')

    const policy = this._assertPinnedPolicyObject()
    check(
      String(policy.githubAppId || '') === String(this.githubAppId),
      `GitHub App ID does not match pinned credentialPolicy.githubAppId`,
      'CREDENTIAL_POLICY_MISMATCH'
    )
    check(
      String(policy.githubInstallationId || '') === String(this.githubInstallationId),
      `GitHub Installation ID does not match pinned credentialPolicy.githubInstallationId`,
      'CREDENTIAL_POLICY_MISMATCH'
    )
    const expectedOwner = policy.githubOwner || ALLOWED_RELEASE_OWNER
    check(expectedOwner === ALLOWED_RELEASE_OWNER, `Disallowed GitHub owner in credentialPolicy: ${expectedOwner}`, 'CREDENTIAL_POLICY_MISMATCH')

    const repoName = repo.split('/')[1]
    const nowMs = Date.parse(this.now())
    const nowSec = Math.floor(nowMs / 1000)
    const jwt = createGitHubAppJwt({
      appId: this.githubAppId,
      privateKeyPem: this.githubPrivateKeyPem,
      nowSec,
    })

    // 1. Independently inspect live GitHub App installation metadata & permission ceiling BEFORE minting.
    const installUrl = this._assertAllowedUrl(
      `${this.githubApiBase}/app/installations/${encodeURIComponent(String(this.githubInstallationId))}`
    )
    const instRes = await this.fetchImpl(installUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'rblvnt-trusted-release-dispatcher/1.0',
      },
    })
    const instText = await readResponseText(instRes)
    check(instRes.ok, `Independent GitHub App installation policy check failed (HTTP ${instRes.status})`, 'UNVERIFIED_CREDENTIAL_POLICY')
    const inst = parseJsonSafe(instText)
    check(inst && typeof inst === 'object', 'GitHub App installation payload missing', 'UNVERIFIED_CREDENTIAL_POLICY')
    check(String(inst.id) === String(this.githubInstallationId), 'GitHub installation ID mismatch in live policy check', 'CREDENTIAL_POLICY_MISMATCH')
    check(String(inst.app_id) === String(this.githubAppId), 'GitHub App ID mismatch in live installation policy check', 'CREDENTIAL_POLICY_MISMATCH')
    check(inst.account?.login === expectedOwner, `GitHub installation bound to wrong owner: ${String(inst.account?.login)}`, 'CREDENTIAL_POLICY_MISMATCH')
    check(inst.suspended_at == null, 'GitHub App installation is suspended', 'CREDENTIAL_INACTIVE')
    check(
      inst.repository_selection === 'selected',
      `GitHub App installation must use selected repositories only (got ${String(inst.repository_selection)})`,
      'EXCESSIVE_PRIVILEGE'
    )
    const instPerms = inst.permissions && typeof inst.permissions === 'object' && !Array.isArray(inst.permissions)
      ? inst.permissions
      : null
    check(instPerms, 'GitHub App installation missing permissions object', 'CREDENTIAL_POLICY_MISMATCH')
    for (const [k, v] of Object.entries(instPerms)) {
      check(
        Object.hasOwn(REQUIRED_GH_MERGE_PERMISSIONS, k),
        `GitHub App installation holds unallowlisted extra permission: ${k}`,
        'EXCESSIVE_PRIVILEGE'
      )
      const allowedLevel = REQUIRED_GH_MERGE_PERMISSIONS[k]
      const validLevel = v === allowedLevel || (allowedLevel === 'write' && v === 'read')
      check(
        validLevel,
        `GitHub App installation permission level exceeds ceiling for ${k}: ${String(v)}`,
        'EXCESSIVE_PRIVILEGE'
      )
    }

    // 2. Mint single-repo short-lived installation token
    const mintUrl = this._assertAllowedUrl(`${this.githubApiBase}/app/installations/${encodeURIComponent(String(this.githubInstallationId))}/access_tokens`)
    const res = await this.fetchImpl(mintUrl, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json',
        'User-Agent': 'rblvnt-trusted-release-dispatcher/1.0',
      },
      body: JSON.stringify({
        repositories: [repoName],
        permissions: expectedPermissions,
      }),
    })
    const mintText = await readResponseText(res)
    check(res.ok, `GitHub installation token mint failed with HTTP ${res.status}`, 'CREDENTIAL_MINT_FAILED')
    const data = parseJsonSafe(mintText)
    check(typeof data?.token === 'string' && data.token.length >= 20, 'GitHub installation token missing from response', 'CREDENTIAL_MINT_FAILED')
    check(typeof data.expires_at === 'string' && Number.isFinite(Date.parse(data.expires_at)), 'GitHub installation token missing expires_at', 'CREDENTIAL_MINT_FAILED')
    const expiresAtMs = Date.parse(data.expires_at)
    check(expiresAtMs > nowMs, 'Minted GitHub token is already expired', 'CREDENTIAL_EXPIRED')
    check(
      expiresAtMs - nowMs <= MAX_GITHUB_INSTALL_TOKEN_TTL_MS,
      `Minted GitHub token TTL exceeds short-lived limit (${Math.round((expiresAtMs - nowMs) / 60000)}m > 65m)`,
      'CREDENTIAL_TTL_EXCEEDED'
    )
    check(data.repository_selection === 'selected', 'GitHub installation token must be restricted to selected repository only', 'EXCESSIVE_PRIVILEGE')
    check(
      Array.isArray(data.repositories) &&
      data.repositories.length === 1 &&
      data.repositories[0]?.full_name === ALLOWED_RELEASE_REPO,
      'GitHub installation token must explicitly enumerate single allowed repository rebelventures/rblvnt',
      'EXCESSIVE_PRIVILEGE'
    )

    // Strict exact-key permission allowlist on minted token
    const grantedPerms = data.permissions && typeof data.permissions === 'object' && !Array.isArray(data.permissions)
      ? data.permissions
      : null
    check(grantedPerms, 'GitHub installation token response missing permissions object', 'CREDENTIAL_SCOPE_MISMATCH')
    const expectedKeys = Object.keys(expectedPermissions).sort()
    const grantedKeys = Object.keys(grantedPerms).sort()
    for (const k of grantedKeys) {
      check(
        Object.hasOwn(expectedPermissions, k),
        `GitHub installation token granted unallowlisted extra permission: ${k}`,
        'EXCESSIVE_PRIVILEGE'
      )
    }
    check(
      grantedKeys.length === expectedKeys.length,
      `GitHub installation token permission set mismatch (expected ${expectedKeys.join(',')}, got ${grantedKeys.join(',')})`,
      'CREDENTIAL_SCOPE_MISMATCH'
    )
    for (const [k, v] of Object.entries(expectedPermissions)) {
      check(
        grantedPerms[k] === v,
        `GitHub installation token permission level mismatch for ${k}: expected ${v}, got ${String(grantedPerms[k])}`,
        'CREDENTIAL_SCOPE_MISMATCH'
      )
    }

    const token = data.token
    this._activeSecrets.add(token)
    let revoked = false
    const revoke = async () => {
      if (revoked) return
      revoked = true
      const revokeUrl = this._assertAllowedUrl(`${this.githubApiBase}/installation/token`)
      const revRes = await this.fetchImpl(revokeUrl, {
        method: 'DELETE',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'rblvnt-trusted-release-dispatcher/1.0',
        },
      })
      await readResponseText(revRes)
      check(revRes.status === 204 || revRes.ok, `GitHub installation token revocation failed with HTTP ${revRes.status}`, 'CREDENTIAL_REVOKE_FAILED')
    }

    return {
      token,
      expiresAt: data.expires_at,
      permissions: { ...grantedPerms },
      revoke,
    }
  }

  async mintGitHubMergeToken({ repo, scope }) {
    check(scope === 'repo_pr_merge_only', `Disallowed GitHub token scope request: ${String(scope)}`, 'EXCESSIVE_PRIVILEGE')
    return this._mintGitHubToken({ repo, expectedPermissions: REQUIRED_GH_MERGE_PERMISSIONS })
  }

  async mintGitHubReadToken({ repo }) {
    return this._mintGitHubToken({ repo, expectedPermissions: REQUIRED_GH_READ_PERMISSIONS })
  }

  /**
   * Verifies the separately scoped Cloudflare Account-Owned Worker-deploy-only
   * token against live provider schema/target evidence, independent token
   * policy inspection, and live negative probes:
   * 1. Pinned credentialPolicy match (accountId, workerName, cloudflareTokenId,
   *    verified cloudflareWorkerEditorPermissionGroupId, verified
   *    cloudflareWorkerResourceKey — fail closed before network calls if
   *    missing, broad, wrong-target, or using an unknown schema).
   * 2. GET /accounts/{accountId}/tokens/verify (deploy token; NEVER /user/tokens/verify,
   *    zero fallback to user tokens) -> active, exact pinned tokenId, valid
   *    not_before, bounded expires_on <= 90 days.
   * 3. Independent permission_groups catalog lookup via separate read-only
   *    cloudflarePolicyVerifierToken:
   *    GET /accounts/{accountId}/tokens/permission_groups -> proves pinned
   *    permissionGroupId is "Individual Workers Editor" with strictly the
   *    verified individual-Worker scope (is_selectable is informational for a
   *    read-only verifier).
   * 4. Independent token policy inspection via separate cloudflarePolicyVerifierToken:
   *    GET /accounts/{accountId}/tokens/{tokenId} (plus canonical
   *    GET /accounts/{accountId}/workers/workers/{workerName} name + id
   *    verification when an opaque Worker ID is configured) -> verifies strictly
   *    1 allow policy nested under the pinned account, bound solely to existing
   *    rblvnt-agents and exact pinned Individual Workers Editor permission group.
   * 5. Seven live negative-capability probes with deploy token confirming HTTP
   *    401/403 on Billing, D1 Admin, Account Tokens, R2, KV, Queues, and either
   *    HTTP 401/403 OR (strictly after independent Editor policy + target
   *    validation succeed) HTTP 200 strict zero-zone empty response on dns_zones
   *    recorded distinctly from explicit 401/403 denials.
   * 6. Positive target-script /settings probe confirming $0 settings.
   */
  async acquireCloudflareDeployToken({ workerName, scope }) {
    check(workerName === ALLOWED_WORKER_NAME, `Disallowed Worker target for Cloudflare credential: ${String(workerName)}`, 'INVALID_TARGET')
    check(scope === 'worker_deploy_only', `Disallowed Cloudflare token scope request: ${String(scope)}`, 'EXCESSIVE_PRIVILEGE')
    check(this.cloudflareApiToken && this.cloudflareAccountId, 'Cloudflare deploy credentials not configured in trusted broker', 'MISSING_CREDENTIAL')

    const policy = this._assertPinnedPolicyObject()
    check(
      policy.cloudflareAccountId === this.cloudflareAccountId,
      'Cloudflare accountId does not match pinned credentialPolicy.cloudflareAccountId',
      'CREDENTIAL_POLICY_MISMATCH'
    )
    const expectedTokenId = typeof policy.cloudflareTokenId === 'string' ? policy.cloudflareTokenId.trim() : ''
    check(expectedTokenId.length >= 4, 'Pinned credentialPolicy.cloudflareTokenId is required', 'UNVERIFIED_CREDENTIAL_POLICY')
    check(
      typeof this.cloudflarePolicyVerifierToken === 'string' && this.cloudflarePolicyVerifierToken.length >= 16,
      'Independent read-only cloudflarePolicyVerifierToken is required to verify deploy token policy binding',
      'UNVERIFIED_CREDENTIAL_POLICY'
    )
    check(
      !safeEqual(this.cloudflarePolicyVerifierToken, this.cloudflareApiToken),
      'cloudflarePolicyVerifierToken must be strictly separate from cloudflareApiToken (shared credential prohibited)',
      'SHARED_CREDENTIAL'
    )

    // Fail closed before any network call if pinned provider permission group ID
    // or individual Worker resource schema/target is missing, broad, unknown, or unrelated.
    const pinned = validatePinnedCloudflareWorkerSchema({
      accountId: this.cloudflareAccountId,
      workerName,
      permissionGroupId: policy.cloudflareWorkerEditorPermissionGroupId,
      workerResourceKey: policy.cloudflareWorkerResourceKey,
      allowOpaqueTargetIdBeforeLiveLookup: true,
    })

    const authHeaders = {
      Authorization: `Bearer ${this.cloudflareApiToken}`,
      Accept: 'application/json',
    }
    const verifierHeaders = {
      Authorization: `Bearer ${this.cloudflarePolicyVerifierToken}`,
      Accept: 'application/json',
    }

    // 1. Account-owned token verify ONLY (consistent with /accounts/{accountId}/tokens/{tokenId};
    // NEVER call or fall back to /user/tokens/verify).
    const verifyUrl = this._assertAllowedUrl(
      `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/tokens/verify`
    )
    const res = await this.fetchImpl(verifyUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: authHeaders,
    })
    const verifyText = await readResponseText(res)
    check(res.ok, `Cloudflare account token verification failed with HTTP ${res.status}`, 'CREDENTIAL_VERIFY_FAILED')
    const body = parseJsonSafe(verifyText)
    check(body && body.success === true && body.result?.status === 'active', 'Cloudflare deploy token is not active', 'CREDENTIAL_INACTIVE')
    check(
      body.result.id === expectedTokenId,
      `Cloudflare deploy token ID mismatch (expected pinned ${expectedTokenId}, live ${String(body.result.id)})`,
      'CREDENTIAL_POLICY_MISMATCH'
    )

    const nowMs = Date.parse(this.now())
    if (body.result.not_before) {
      const notBeforeMs = Date.parse(body.result.not_before)
      check(Number.isFinite(notBeforeMs) && notBeforeMs <= nowMs, 'Cloudflare deploy token is not yet valid', 'CREDENTIAL_NOT_YET_VALID')
    }
    check(typeof body.result.expires_on === 'string' && Number.isFinite(Date.parse(body.result.expires_on)), 'Cloudflare deploy token must have an explicit expiration (expires_on)', 'CREDENTIAL_UNBOUNDED')
    const expiresOnMs = Date.parse(body.result.expires_on)
    check(expiresOnMs > nowMs, 'Cloudflare deploy token has expired', 'CREDENTIAL_EXPIRED')
    check(
      expiresOnMs - nowMs <= MAX_CLOUDFLARE_TOKEN_TTL_DAYS * 86400000,
      `Cloudflare deploy token TTL exceeds maximum ${MAX_CLOUDFLARE_TOKEN_TTL_DAYS} days`,
      'CREDENTIAL_TTL_EXCEEDED'
    )

    // 2. Independent live permission_groups schema lookup using separate read-only verifier token
    const permGroupsUrl = this._assertAllowedUrl(
      `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/tokens/permission_groups`
    )
    const pgRes = await this.fetchImpl(permGroupsUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: verifierHeaders,
    })
    const pgText = await readResponseText(pgRes)
    check(pgRes.ok, `Independent Cloudflare permission_groups lookup failed (HTTP ${pgRes.status})`, 'UNVERIFIED_CREDENTIAL_POLICY')
    const pgJson = parseJsonSafe(pgText)
    check(pgJson?.success === true && Array.isArray(pgJson?.result), 'Independent Cloudflare permission_groups response invalid', 'UNVERIFIED_CREDENTIAL_POLICY')
    const verifiedPermissionGroup = pgJson.result.find(
      entry => typeof entry?.id === 'string' && entry.id.trim().toLowerCase() === pinned.permissionGroupId
    )
    check(
      Boolean(verifiedPermissionGroup),
      `Pinned Cloudflare permission group ID ${pinned.permissionGroupId} not found in live /accounts/${this.cloudflareAccountId}/tokens/permission_groups`,
      'UNVERIFIED_CREDENTIAL_POLICY'
    )
    validateVerifiedCloudflarePermissionGroup({
      verifiedPermissionGroup,
      expectedPermissionGroupId: pinned.permissionGroupId,
      expectedScopePrefix: pinned.scopePrefix,
    })

    // 3. Independent Cloudflare token policy inspection using separate read-only verifier token
    const policyUrl = this._assertAllowedUrl(
      `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/tokens/${encodeURIComponent(expectedTokenId)}`
    )
    const policyRes = await this.fetchImpl(policyUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: verifierHeaders,
    })
    const policyText = await readResponseText(policyRes)
    check(policyRes.ok, `Independent Cloudflare token policy lookup failed (HTTP ${policyRes.status})`, 'UNVERIFIED_CREDENTIAL_POLICY')
    const policyJson = parseJsonSafe(policyText)
    check(policyJson?.success === true && policyJson?.result, 'Independent Cloudflare token policy response invalid', 'UNVERIFIED_CREDENTIAL_POLICY')

    // 4. If an opaque 32-hex/UUID Worker ID is pinned, independently verify canonical
    //    live Worker metadata (name + id) via GET /accounts/{accountId}/workers/workers/{workerName}
    //    using the separate read-only verifier token BEFORE policy acceptance.
    let verifiedTargetWorkerId = null
    if (pinned.targetKind === 'pending_live_worker_id') {
      const targetMetaUrl = this._assertAllowedUrl(
        `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/workers/workers/${encodeURIComponent(workerName)}`
      )
      const metaRes = await this.fetchImpl(targetMetaUrl, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: verifierHeaders,
      })
      const metaText = await readResponseText(metaRes)
      check(metaRes.ok, `Independent canonical Worker metadata lookup failed for ${workerName} (HTTP ${metaRes.status})`, 'UNVERIFIED_CREDENTIAL_POLICY')
      const metaJson = parseJsonSafe(metaText)
      check(
        metaJson?.success === true && metaJson?.result,
        `Independent canonical Worker metadata response invalid for ${workerName}`,
        'UNVERIFIED_CREDENTIAL_POLICY'
      )
      const canonicalWorker = validateCanonicalCloudflareWorkerMetadata({
        metadataResult: metaJson.result,
        expectedWorkerName: workerName,
        contextLabel: 'Independent canonical Worker metadata',
      })
      verifiedTargetWorkerId = canonicalWorker.id
    }

    assertCloudflarePolicyBinding({
      policyResult: policyJson.result,
      expectedTokenId,
      expectedExpiresOn: body.result.expires_on,
      accountId: this.cloudflareAccountId,
      workerName,
      expectedPermissionGroupId: pinned.permissionGroupId,
      expectedWorkerResourceKey: pinned.workerResourceKey,
      verifiedPermissionGroup,
      verifiedTargetWorkerId,
      allowedPermissionGroups: policy.allowedCfPermissionGroups || ALLOWED_CF_PERMISSION_GROUPS,
    })
    const independentPolicyValidated = true

    // 5. Real effective-scope negative capability probes with the deploy token
    const deniedCapabilities = []
    const noVisibleResourcesCapabilities = []
    const capabilityProbeOutcomes = {}
    for (const probe of FORBIDDEN_CF_PROBE_PATHS) {
      const probeUrl = this._assertAllowedUrl(`${this.cloudflareApiBase}${probe.path(this.cloudflareAccountId)}`)
      const probeRes = await this.fetchImpl(probeUrl, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: authHeaders,
      })
      // Always drain response body so HTTP/1.1 keep-alive connections are returned cleanly to the pool.
      const probeText = await readResponseText(probeRes)
      if (probeRes.status === 401 || probeRes.status === 403) {
        deniedCapabilities.push(probe.name)
        capabilityProbeOutcomes[probe.name] = { outcome: 'denied', httpStatus: probeRes.status }
        continue
      }
      if (independentPolicyValidated && probe.name === 'dns_zones' && probeRes.status === 200) {
        const probeJson = parseJsonSafe(probeText)
        check(
          isStrictEmptyCloudflareZonesResponse(probeJson),
          'Cloudflare deploy token dns_zones probe returned HTTP 200 without strict zero-zone empty response (nonempty, contradictory, missing, malformed, or error payload)',
          'EXCESSIVE_PRIVILEGE'
        )
        // Distinct from explicit 401/403 denial; never treated alone as proof of denied permissions.
        noVisibleResourcesCapabilities.push(probe.name)
        capabilityProbeOutcomes[probe.name] = {
          outcome: 'no_zones_visible',
          httpStatus: 200,
          resultLength: 0,
          count: 0,
          totalCount: 0,
          errorsLength: 0,
        }
        continue
      }
      check(
        false,
        `Cloudflare deploy token unexpectedly permitted or failed to deny forbidden capability "${probe.name}" (HTTP ${probeRes.status})`,
        'EXCESSIVE_PRIVILEGE'
      )
    }

    // 6. Positive target-script settings probe confirming least-privilege Worker reachability & $0 settings,
    //    plus canonical Worker metadata identity cross-check when an opaque Worker ID is pinned.
    const settingsUrl = this._assertAllowedUrl(
      `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/workers/scripts/${encodeURIComponent(workerName)}/settings`
    )
    const settingsRes = await this.fetchImpl(settingsUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: authHeaders,
    })
    const settingsText = await readResponseText(settingsRes)
    check(settingsRes.ok, `Cloudflare deploy token cannot read target Worker settings (HTTP ${settingsRes.status})`, 'CREDENTIAL_SCOPE_MISMATCH')
    const settingsJson = parseJsonSafe(settingsText)
    check(settingsJson?.success === true && settingsJson?.result, 'Cloudflare target Worker settings payload invalid', 'CREDENTIAL_SCOPE_MISMATCH')
    if (verifiedTargetWorkerId) {
      // Live /workers/scripts/{name}/settings may omit both tag and id (#582); verify
      // canonical identity via GET /accounts/{accountId}/workers/workers/{workerName}
      // with the deploy token, and reject any conflicting optional tag/id on settings.
      const deployMetaUrl = this._assertAllowedUrl(
        `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/workers/workers/${encodeURIComponent(workerName)}`
      )
      const deployMetaRes = await this.fetchImpl(deployMetaUrl, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: authHeaders,
      })
      const deployMetaText = await readResponseText(deployMetaRes)
      check(
        deployMetaRes.ok,
        `Deploy-token canonical Worker metadata lookup failed for ${workerName} (HTTP ${deployMetaRes.status})`,
        'CREDENTIAL_SCOPE_MISMATCH'
      )
      const deployMetaJson = parseJsonSafe(deployMetaText)
      check(
        deployMetaJson?.success === true && deployMetaJson?.result,
        `Deploy-token canonical Worker metadata response invalid for ${workerName}`,
        'UNVERIFIED_CREDENTIAL_POLICY'
      )
      const deployCanonical = validateCanonicalCloudflareWorkerMetadata({
        metadataResult: deployMetaJson.result,
        expectedWorkerName: workerName,
        contextLabel: 'Deploy-token canonical Worker metadata',
      })
      check(
        deployCanonical.id.toLowerCase() === verifiedTargetWorkerId.toLowerCase(),
        `Deploy-token canonical Worker id mismatch for ${workerName}`,
        'CREDENTIAL_POLICY_MISMATCH'
      )
      const settingsOptionalId = String(settingsJson.result.tag || settingsJson.result.id || '').trim()
      if (settingsOptionalId.length > 0) {
        check(
          settingsOptionalId.toLowerCase() === verifiedTargetWorkerId.toLowerCase(),
          `Deploy-token target Worker settings tag/id conflicts with canonical Worker id for ${workerName}`,
          'CREDENTIAL_POLICY_MISMATCH'
        )
      }
    }
    check(settingsJson.result.logpush !== true, 'Target Worker has logpush enabled (billing guard violation)', 'BILLING_GUARD_FAILED')
    for (const b of settingsJson.result.bindings || []) {
      check(!FORBIDDEN_CF_BINDING_TYPES.includes(b.type), `Target Worker has forbidden paid binding type: ${b.type}`, 'BILLING_GUARD_FAILED')
    }

    return {
      token: this.cloudflareApiToken,
      accountId: this.cloudflareAccountId,
      tokenId: expectedTokenId,
      expiresOn: body.result.expires_on,
      policyVerified: true,
      verifiedPermissionGroupId: pinned.permissionGroupId,
      verifiedWorkerScope: pinned.scopePrefix,
      verifiedDeniedCapabilities: deniedCapabilities,
      verifiedNoVisibleResources: noVisibleResourcesCapabilities,
      capabilityProbeOutcomes,
    }
  }

  registerSecret(secret) {
    if (typeof secret === 'string' && secret.trim().length >= 8) {
      this._activeSecrets.add(secret.trim())
    }
  }

  redact(value) {
    return redactSecrets(value, [...this._activeSecrets, this.cloudflareAccountId].filter(Boolean))
  }
}

/**
 * In-memory short-lived GitHub installation token provider for the dedicated
 * read-only RBLVNT Release Reader App (#555/#561: separate App ID, installation
 * ID, and protected RSA private key file from the Merge/Runner App).
 *
 * - Verifies live installation metadata, non-suspended status, selected-only
 *   repository selection, exact #555 reader permission set (actions/checks/
 *   contents/metadata/pull_requests: read), single-repo scope, and bounded <=65m
 *   expiry on every mint/renewal.
 * - Refreshes proactively before reads at T - 5 min (refreshLeadMs).
 * - Coalesces concurrent refreshes into a single in-flight mint (single-flight).
 * - Fails closed without stale-token or merge-token fallback on any error.
 * - Revokes superseded tokens immediately on renewal and active tokens on close().
 */
export class GitHubReaderTokenProvider {
  constructor({
    appId,
    installationId,
    privateKeyPem,
    apiBase = 'https://api.github.com',
    repo = ALLOWED_RELEASE_REPO,
    owner = ALLOWED_RELEASE_OWNER,
    refreshLeadMs = DEFAULT_READER_REFRESH_LEAD_MS,
    allowedOrigins = null,
    fetchImpl = globalThis.fetch,
    timeoutMs = 15000,
    now = () => new Date().toISOString(),
    onSecretIssued = null,
    mergeAppId = null,
    mergeInstallationId = null,
    mergePrivateKeyPem = null,
  } = {}) {
    check(repo === ALLOWED_RELEASE_REPO, `Disallowed repository for Reader provider: ${String(repo)}`, 'INVALID_REPO')
    check(owner === ALLOWED_RELEASE_OWNER, `Disallowed owner for Reader provider: ${String(owner)}`, 'CREDENTIAL_POLICY_MISMATCH')
    check(appId !== null && appId !== undefined && /^[0-9]{1,20}$/.test(String(appId).trim()), 'Numeric Reader GitHub App ID required', 'INVALID_APP_CONFIG')
    check(installationId !== null && installationId !== undefined && /^[0-9]{1,20}$/.test(String(installationId).trim()), 'Numeric Reader GitHub Installation ID required', 'INVALID_APP_CONFIG')
    check(typeof privateKeyPem === 'string' && privateKeyPem.includes('PRIVATE KEY'), 'Valid Reader RSA private key PEM required', 'INVALID_APP_CONFIG')
    check(Number.isFinite(refreshLeadMs) && refreshLeadMs >= 1000 && refreshLeadMs <= 30 * 60 * 1000, 'Valid refreshLeadMs (1s-30m) required', 'INVALID_TTL')

    this.appId = String(appId).trim()
    this.installationId = String(installationId).trim()
    this.privateKeyPem = privateKeyPem
    this.apiBase = apiBase.replace(/\/+$/, '')
    this.repo = repo
    this.owner = owner
    this.refreshLeadMs = refreshLeadMs
    this.allowedOrigins = new Set(allowedOrigins || [new URL(this.apiBase).origin])
    this.fetchImpl = fetchImpl
    this.timeoutMs = timeoutMs
    this.now = now
    this.onSecretIssued = typeof onSecretIssued === 'function' ? onSecretIssued : null

    if (mergeAppId != null) {
      check(String(mergeAppId).trim() !== this.appId, 'Reader App ID must be strictly separate from Merge/Runner App ID', 'SHARED_CREDENTIAL')
    }
    if (mergeInstallationId != null) {
      check(String(mergeInstallationId).trim() !== this.installationId, 'Reader Installation ID must be strictly separate from Merge/Runner Installation ID', 'SHARED_CREDENTIAL')
    }
    if (mergePrivateKeyPem) {
      assertDistinctRsaKeyPairs(this.privateKeyPem, mergePrivateKeyPem)
    }

    this._activeSecrets = new Set([this.privateKeyPem])
    this._current = null
    this._unrevokedLeases = new Set()
    this._pendingCleanupLeases = new Set()
    this._cleanupFailed = false
    this._refreshPromise = null
    this._closed = false
    this._stats = { mints: 0, revocations: 0, revocationFailures: 0, coalescedWaits: 0 }
  }

  _assertAllowedUrl(urlStr) {
    const u = new URL(urlStr)
    const isLocalhost = u.hostname === '127.0.0.1' || u.hostname === 'localhost'
    check(u.protocol === 'https:' || (u.protocol === 'http:' && isLocalhost), `Disallowed protocol for Reader credential call: ${u.protocol}`, 'UNSAFE_URL')
    check(this.allowedOrigins.has(u.origin), `Origin outside Reader provider allowlist: ${u.origin}`, 'UNSAFE_URL')
    return u.toString()
  }

  _assertExactReaderPermissions(perms, contextLabel) {
    check(perms && typeof perms === 'object' && !Array.isArray(perms), `${contextLabel} missing permissions object`, 'CREDENTIAL_POLICY_MISMATCH')
    const expectedKeys = Object.keys(REQUIRED_GH_READER_PERMISSIONS).sort()
    const actualKeys = Object.keys(perms).sort()
    for (const k of actualKeys) {
      check(
        Object.hasOwn(REQUIRED_GH_READER_PERMISSIONS, k),
        `${contextLabel} holds unallowlisted extra permission: ${k}`,
        'EXCESSIVE_PRIVILEGE'
      )
      check(
        perms[k] === REQUIRED_GH_READER_PERMISSIONS[k],
        `${contextLabel} permission level violation for ${k}: expected ${REQUIRED_GH_READER_PERMISSIONS[k]}, got ${String(perms[k])}`,
        'EXCESSIVE_PRIVILEGE'
      )
    }
    for (const k of expectedKeys) {
      check(
        Object.hasOwn(perms, k) && perms[k] === REQUIRED_GH_READER_PERMISSIONS[k],
        `${contextLabel} missing required reader permission: ${k}`,
        'CREDENTIAL_SCOPE_MISMATCH'
      )
    }
  }

  _sanitizeError(err, fallbackCode = 'CREDENTIAL_REVOKE_FAILED') {
    const safeMsg = this.redact(err?.message || String(err || fallbackCode))
    const sanitized = new Error(safeMsg)
    sanitized.code = err?.code || fallbackCode
    if (typeof err?.failedRevocations === 'number') sanitized.failedRevocations = err.failedRevocations
    if (typeof err?.unrevokedCount === 'number') sanitized.unrevokedCount = err.unrevokedCount
    if (typeof err?.supersededRevoked === 'boolean') sanitized.supersededRevoked = err.supersededRevoked
    if (typeof err?.replacementRevoked === 'boolean') sanitized.replacementRevoked = err.replacementRevoked
    if (typeof err?.cleanupError === 'string') sanitized.cleanupError = this.redact(err.cleanupError)
    return sanitized
  }

  _assertCleanupNotBlocked() {
    if (this._cleanupFailed || this._pendingCleanupLeases.size > 0) {
      const err = new Error(
        this.redact(
          `GitHub Reader token provider is latched failed with ${this._unrevokedLeases.size} unrevoked token(s); confirm cleanup via close() and create a fresh provider instance`
        )
      )
      err.code = 'CREDENTIAL_REVOKE_FAILED'
      err.unrevokedCount = this._unrevokedLeases.size
      throw err
    }
  }

  async _tryRevokeLease(lease) {
    if (!lease || lease.revoked || typeof lease.token !== 'string' || lease.token.length < 20) {
      return { ok: true, skipped: true }
    }
    this._unrevokedLeases.add(lease)
    try {
      const revokeUrl = this._assertAllowedUrl(`${this.apiBase}/installation/token`)
      const revRes = await this.fetchImpl(revokeUrl, {
        method: 'DELETE',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          Authorization: `Bearer ${lease.token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'rblvnt-trusted-release-dispatcher/1.0',
        },
      })
      await readResponseText(revRes)
      const ok = revRes.status === 204 || revRes.ok || revRes.status === 401
      if (ok) {
        lease.revoked = true
        this._unrevokedLeases.delete(lease)
        this._pendingCleanupLeases.delete(lease)
        this._stats.revocations += 1
        return { ok: true, status: revRes.status }
      }
      this._cleanupFailed = true
      this._pendingCleanupLeases.add(lease)
      this._stats.revocationFailures += 1
      const err = new Error(`GitHub Reader token revocation failed with HTTP ${revRes.status}`)
      err.code = 'CREDENTIAL_REVOKE_FAILED'
      err.httpStatus = revRes.status
      return { ok: false, status: revRes.status, error: this._sanitizeError(err, 'CREDENTIAL_REVOKE_FAILED') }
    } catch (err) {
      this._cleanupFailed = true
      this._pendingCleanupLeases.add(lease)
      this._stats.revocationFailures += 1
      const wrapped = new Error(`GitHub Reader token revocation failed: ${this.redact(err?.message || String(err))}`)
      wrapped.code = 'CREDENTIAL_REVOKE_FAILED'
      return { ok: false, status: null, error: wrapped }
    }
  }

  async _revokeLease(lease) {
    const res = await this._tryRevokeLease(lease)
    if (!res.ok) throw res.error
    return true
  }

  async _mintAndVerifyLease(repo) {
    check(!this._closed, 'GitHub Reader token provider is closed', 'CREDENTIAL_PROVIDER_CLOSED')
    this._assertCleanupNotBlocked()
    const repoName = repo.split('/')[1]
    const nowMs = Date.parse(this.now())
    check(Number.isFinite(nowMs), 'Invalid clock timestamp in Reader token provider', 'INVALID_TIME')
    const nowSec = Math.floor(nowMs / 1000)

    const jwt = createGitHubAppJwt({
      appId: this.appId,
      privateKeyPem: this.privateKeyPem,
      nowSec,
    })

    // 1. Live Reader installation inspection BEFORE minting
    const installUrl = this._assertAllowedUrl(
      `${this.apiBase}/app/installations/${encodeURIComponent(this.installationId)}`
    )
    const instRes = await this.fetchImpl(installUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'rblvnt-trusted-release-dispatcher/1.0',
      },
    })
    const instText = await readResponseText(instRes)
    check(instRes.ok, `GitHub Reader installation policy check failed (HTTP ${instRes.status})`, 'UNVERIFIED_CREDENTIAL_POLICY')
    const inst = parseJsonSafe(instText)
    check(inst && typeof inst === 'object', 'GitHub Reader installation payload missing', 'UNVERIFIED_CREDENTIAL_POLICY')
    check(String(inst.id) === this.installationId, 'GitHub Reader installation ID mismatch', 'CREDENTIAL_POLICY_MISMATCH')
    check(String(inst.app_id) === this.appId, 'GitHub Reader App ID mismatch', 'CREDENTIAL_POLICY_MISMATCH')
    check(inst.account?.login === this.owner, `GitHub Reader installation bound to wrong owner: ${String(inst.account?.login)}`, 'CREDENTIAL_POLICY_MISMATCH')
    check(inst.suspended_at == null, 'GitHub Reader installation is suspended', 'CREDENTIAL_INACTIVE')
    check(
      inst.repository_selection === 'selected',
      `GitHub Reader installation must use selected repositories only (got ${String(inst.repository_selection)})`,
      'EXCESSIVE_PRIVILEGE'
    )
    this._assertExactReaderPermissions(inst.permissions, 'GitHub Reader installation')

    // 2. Mint single-repo short-lived Reader installation token
    const mintUrl = this._assertAllowedUrl(
      `${this.apiBase}/app/installations/${encodeURIComponent(this.installationId)}/access_tokens`
    )
    const res = await this.fetchImpl(mintUrl, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json',
        'User-Agent': 'rblvnt-trusted-release-dispatcher/1.0',
      },
      body: JSON.stringify({
        repositories: [repoName],
        permissions: REQUIRED_GH_READER_PERMISSIONS,
      }),
    })
    const mintText = await readResponseText(res)
    check(res.ok, `GitHub Reader installation token mint failed with HTTP ${res.status}`, 'CREDENTIAL_MINT_FAILED')
    const data = parseJsonSafe(mintText)
    check(typeof data?.token === 'string' && data.token.length >= 20, 'GitHub Reader installation token missing from response', 'CREDENTIAL_MINT_FAILED')

    const token = data.token
    this._activeSecrets.add(token)
    if (this.onSecretIssued) this.onSecretIssued(token)
    const candidateLease = { token, revoked: false }
    this._unrevokedLeases.add(candidateLease)

    try {
      check(typeof data.expires_at === 'string' && Number.isFinite(Date.parse(data.expires_at)), 'GitHub Reader token missing expires_at', 'CREDENTIAL_MINT_FAILED')
      const expiresAtMs = Date.parse(data.expires_at)
      check(expiresAtMs > nowMs, 'Minted GitHub Reader token is already expired', 'CREDENTIAL_EXPIRED')
      check(
        expiresAtMs - nowMs <= MAX_GITHUB_INSTALL_TOKEN_TTL_MS,
        `Minted GitHub Reader token TTL exceeds short-lived limit (${Math.round((expiresAtMs - nowMs) / 60000)}m > 65m)`,
        'CREDENTIAL_TTL_EXCEEDED'
      )
      check(data.repository_selection === 'selected', 'GitHub Reader token must be restricted to selected repository only', 'EXCESSIVE_PRIVILEGE')
      check(
        Array.isArray(data.repositories) &&
        data.repositories.length === 1 &&
        data.repositories[0]?.full_name === ALLOWED_RELEASE_REPO,
        'GitHub Reader token must explicitly enumerate single allowed repository rebelventures/rblvnt',
        'EXCESSIVE_PRIVILEGE'
      )
      this._assertExactReaderPermissions(data.permissions, 'GitHub Reader installation token')

      candidateLease.expiresAt = data.expires_at
      candidateLease.expiresAtMs = expiresAtMs
      candidateLease.permissions = { ...data.permissions }
      return candidateLease
    } catch (err) {
      const cleanup = await this._tryRevokeLease(candidateLease)
      const sanitized = this._sanitizeError(err, err?.code || 'CREDENTIAL_SCOPE_MISMATCH')
      if (!cleanup.ok) {
        sanitized.cleanupError = cleanup.error.message
      }
      throw sanitized
    }
  }

  async _refresh(repo) {
    const previous = this._current
    let next = null
    try {
      next = await this._mintAndVerifyLease(repo)
      this._stats.mints += 1

      if (this._closed) {
        this._current = null
        const cleanups = [await this._tryRevokeLease(next)]
        if (previous && !previous.revoked && previous.token !== next.token) {
          cleanups.push(await this._tryRevokeLease(previous))
        }
        const failed = cleanups.filter(r => !r.ok)
        if (failed.length > 0) {
          const revokeErr = new Error(
            this.redact(
              `GitHub Reader token provider closed during refresh and ${failed.length} token revocation(s) failed: ${failed.map(f => f.error.message).join('; ')}`
            )
          )
          revokeErr.code = 'CREDENTIAL_REVOKE_FAILED'
          revokeErr.failedRevocations = failed.length
          throw revokeErr
        }
        check(false, 'GitHub Reader token provider closed during refresh', 'CREDENTIAL_PROVIDER_CLOSED')
      }

      if (previous && !previous.revoked && previous.token !== next.token) {
        const prevRevoke = await this._tryRevokeLease(previous)
        if (!prevRevoke.ok) {
          // Fail closed on unresolved renewal cleanup: do NOT cache or return the
          // replacement token, and attempt replacement token cleanup immediately.
          this._current = null
          const nextRevoke = await this._tryRevokeLease(next)
          const detail = nextRevoke.ok
            ? 'replacement token revoked cleanly'
            : `replacement token cleanup also failed (${nextRevoke.error.message})`
          const err = new Error(
            this.redact(
              `GitHub Reader renewal failed closed: superseded token revocation failed (${prevRevoke.error.message}); ${detail}`
            )
          )
          err.code = 'CREDENTIAL_REVOKE_FAILED'
          err.supersededRevoked = false
          err.replacementRevoked = Boolean(nextRevoke.ok)
          throw err
        }
      }

      this._current = next
      return next.token
    } catch (err) {
      // Fail closed: NEVER fall back to stale, expiring, or unverified cached token
      if (this._current === previous) this._current = null
      if (!next && previous && !previous.revoked) {
        const prevCleanup = await this._tryRevokeLease(previous)
        const sanitized = this._sanitizeError(err, err?.code || 'CREDENTIAL_MINT_FAILED')
        if (!prevCleanup.ok) {
          sanitized.cleanupError = prevCleanup.error.message
        }
        throw sanitized
      }
      throw this._sanitizeError(err, err?.code || 'CREDENTIAL_MINT_FAILED')
    }
  }

  async getToken({ repo = ALLOWED_RELEASE_REPO } = {}) {
    check(!this._closed, 'GitHub Reader token provider is closed', 'CREDENTIAL_PROVIDER_CLOSED')
    check(repo === ALLOWED_RELEASE_REPO, `Disallowed repository for GitHub Reader token: ${String(repo)}`, 'INVALID_REPO')

    const nowMs = Date.parse(this.now())
    check(Number.isFinite(nowMs), 'Invalid clock timestamp in Reader token provider', 'INVALID_TIME')

    this._assertCleanupNotBlocked()

    if (this._current && !this._current.revoked && (this._current.expiresAtMs - nowMs) > this.refreshLeadMs) {
      return this._current.token
    }

    if (this._refreshPromise) {
      this._stats.coalescedWaits += 1
      return await this._refreshPromise
    }

    this._refreshPromise = this._refresh(repo).finally(() => {
      this._refreshPromise = null
    })
    return await this._refreshPromise
  }

  async invalidateToken(token = null) {
    const current = this._current
    if (!current) return false
    if (token && !safeEqual(current.token, token)) return false
    this._current = null
    return await this._revokeLease(current)
  }

  async close() {
    this._closed = true
    if (this._refreshPromise) {
      try { await this._refreshPromise } catch {}
    }
    const pending = new Set(this._unrevokedLeases)
    const active = this._current
    this._current = null
    if (active && !active.revoked) {
      pending.add(active)
    }
    const failures = []
    for (const lease of pending) {
      if (!lease || lease.revoked) {
        this._unrevokedLeases.delete(lease)
        continue
      }
      const res = await this._tryRevokeLease(lease)
      if (!res.ok) failures.push(res.error)
    }
    if (failures.length > 0) {
      const err = new Error(
        this.redact(
          `GitHub Reader token provider close failed to revoke ${failures.length} token(s): ${failures.map(f => f.message).join('; ')}`
        )
      )
      err.code = 'CREDENTIAL_REVOKE_FAILED'
      err.failedRevocations = failures.length
      err.unrevokedCount = this._unrevokedLeases.size
      throw err
    }
    return {
      closed: true,
      mints: this._stats.mints,
      revocations: this._stats.revocations,
      revocationFailures: this._stats.revocationFailures,
      coalescedWaits: this._stats.coalescedWaits,
      unrevokedCount: this._unrevokedLeases.size,
    }
  }

  getStats() {
    return {
      ...this._stats,
      closed: this._closed,
      cleanupBlocked: this._cleanupFailed || this._pendingCleanupLeases.size > 0,
      hasActiveToken: Boolean(this._current && !this._current.revoked),
      unrevokedCount: this._unrevokedLeases.size,
      activeExpiresAt: this._current?.expiresAt || null,
    }
  }

  redact(value) {
    return redactSecrets(value, [...this._activeSecrets])
  }
}

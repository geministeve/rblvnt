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

export const ALLOWED_CF_PERMISSION_GROUPS = Object.freeze([
  'Workers Scripts Write',
  'Workers Scripts Read',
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

/**
 * Validates that a Cloudflare token policy object strictly binds the token to
 * ONLY the single pinned account/worker with zero wildcard/zone/other-account
 * resources and ONLY allowlisted Worker Scripts permission groups.
 */
function assertCloudflarePolicyBinding({ policyResult, expectedTokenId, expectedExpiresOn, accountId, workerName, allowedPermissionGroups }) {
  check(policyResult && typeof policyResult === 'object', 'Independent Cloudflare token policy payload missing', 'UNVERIFIED_CREDENTIAL_POLICY')
  check(policyResult.id === expectedTokenId, `Cloudflare token ID mismatch in independent policy inspection (expected ${expectedTokenId}, got ${String(policyResult.id)})`, 'CREDENTIAL_POLICY_MISMATCH')
  check(policyResult.status === 'active', `Independent Cloudflare token policy status is not active: ${String(policyResult.status)}`, 'CREDENTIAL_INACTIVE')
  check(policyResult.expires_on === expectedExpiresOn, 'Independent Cloudflare token policy expires_on does not match /verify response', 'CREDENTIAL_POLICY_MISMATCH')

  const policies = policyResult.policies
  check(Array.isArray(policies) && policies.length > 0, 'Cloudflare token policy must declare at least one explicit policy', 'CREDENTIAL_POLICY_MISMATCH')

  const allowedAcctResource = `com.cloudflare.api.account.${accountId}`
  const allowedWorkerResource = `com.cloudflare.edge.account.${accountId}.worker.${workerName}`
  const allowedGroupSet = new Set(allowedPermissionGroups)
  let sawWorkersWrite = false

  for (const policy of policies) {
    check(policy && typeof policy === 'object', 'Invalid Cloudflare policy entry', 'CREDENTIAL_POLICY_MISMATCH')
    check(policy.effect === 'allow', `Unexpected Cloudflare policy effect: ${String(policy.effect)}`, 'CREDENTIAL_POLICY_MISMATCH')

    // Strict resource allowlist: ONLY exact single pinned account or exact single pinned worker script.
    const resources = policy.resources
    check(resources && typeof resources === 'object' && !Array.isArray(resources), 'Cloudflare policy missing resources map', 'CREDENTIAL_POLICY_MISMATCH')
    const resourceKeys = Object.keys(resources)
    check(resourceKeys.length > 0, 'Cloudflare policy resources map cannot be empty', 'CREDENTIAL_POLICY_MISMATCH')
    for (const rk of resourceKeys) {
      check(
        rk === allowedAcctResource || rk === allowedWorkerResource,
        `Cloudflare token policy grants disallowed or wildcard resource scope: ${rk}`,
        'EXCESSIVE_PRIVILEGE'
      )
      const rv = resources[rk]
      if (typeof rv === 'string') {
        check(rv === '*', `Unexpected Cloudflare resource value for ${rk}: ${rv}`, 'CREDENTIAL_POLICY_MISMATCH')
      } else if (rv && typeof rv === 'object' && !Array.isArray(rv)) {
        const subKeys = Object.keys(rv)
        check(subKeys.length > 0, `Empty nested resource scope under ${rk}`, 'CREDENTIAL_POLICY_MISMATCH')
        for (const sk of subKeys) {
          check(
            sk === allowedWorkerResource && rv[sk] === '*',
            `Cloudflare token policy grants disallowed nested resource scope: ${sk}`,
            'EXCESSIVE_PRIVILEGE'
          )
        }
      } else {
        check(false, `Malformed Cloudflare resource scope for ${rk}`, 'CREDENTIAL_POLICY_MISMATCH')
      }
    }

    // Strict permission_groups allowlist
    const groups = policy.permission_groups
    check(Array.isArray(groups) && groups.length > 0, 'Cloudflare policy missing permission_groups', 'CREDENTIAL_POLICY_MISMATCH')
    for (const grp of groups) {
      const name = typeof grp?.name === 'string' ? grp.name.trim() : ''
      check(
        name.length > 0 && allowedGroupSet.has(name),
        `Cloudflare token policy grants unallowlisted permission group: ${name || '<empty>'}`,
        'EXCESSIVE_PRIVILEGE'
      )
      if (name === 'Workers Scripts Write') sawWorkersWrite = true
    }
  }

  check(sawWorkersWrite, 'Cloudflare deploy token policy missing required "Workers Scripts Write" permission group', 'CREDENTIAL_SCOPE_MISMATCH')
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
 * - Cloudflare: verifies pinned token ID + active <=90d /user/tokens/verify,
 *   independently inspects actual token policies[] via a SEPARATE read-only
 *   cloudflarePolicyVerifierToken (GET /accounts/{id}/tokens/{tokenId}) to
 *   enforce exact account/worker resource binding and allowlisted permission
 *   groups, runs 7 live negative-capability 401/403 probes with the deploy
 *   token, and confirms $0 target Worker /settings.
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
   * Verifies the separately scoped Cloudflare Worker-deploy-only token against
   * BOTH live negative probes AND an independent read-only Cloudflare policy
   * verifier credential (strictly distinct from the deploy token):
   * 1. Pinned credentialPolicy match (accountId, workerName, cloudflareTokenId).
   * 2. GET /user/tokens/verify (deploy token) -> active, exact pinned tokenId,
   *    valid not_before, bounded expires_on <= 90 days.
   * 3. Independent policy inspection via separate cloudflarePolicyVerifierToken:
   *    GET /accounts/{accountId}/tokens/{tokenId} -> verifies actual policies[]
   *    (effect=allow, single pinned account/worker resource, allowlisted
   *    Workers Scripts permission groups only, matching expires_on & active status).
   * 4. Seven live negative-capability probes with deploy token confirming HTTP
   *    401/403 on Billing, DNS/Zones, D1 Admin, Account Tokens, R2, KV, Queues.
   * 5. Positive target-script /settings probe confirming $0 settings.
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

    const authHeaders = {
      Authorization: `Bearer ${this.cloudflareApiToken}`,
      Accept: 'application/json',
    }

    // 1. Real /user/tokens/verify status + pinned tokenId + bounded TTL
    const verifyUrl = this._assertAllowedUrl(`${this.cloudflareApiBase}/user/tokens/verify`)
    const res = await this.fetchImpl(verifyUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: authHeaders,
    })
    const verifyText = await readResponseText(res)
    check(res.ok, `Cloudflare token verification failed with HTTP ${res.status}`, 'CREDENTIAL_VERIFY_FAILED')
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

    // 2. Independent Cloudflare token policy inspection using separate read-only verifier token
    const policyUrl = this._assertAllowedUrl(
      `${this.cloudflareApiBase}/accounts/${encodeURIComponent(this.cloudflareAccountId)}/tokens/${encodeURIComponent(expectedTokenId)}`
    )
    const policyRes = await this.fetchImpl(policyUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        Authorization: `Bearer ${this.cloudflarePolicyVerifierToken}`,
        Accept: 'application/json',
      },
    })
    const policyText = await readResponseText(policyRes)
    check(policyRes.ok, `Independent Cloudflare token policy lookup failed (HTTP ${policyRes.status})`, 'UNVERIFIED_CREDENTIAL_POLICY')
    const policyJson = parseJsonSafe(policyText)
    check(policyJson?.success === true && policyJson?.result, 'Independent Cloudflare token policy response invalid', 'UNVERIFIED_CREDENTIAL_POLICY')
    assertCloudflarePolicyBinding({
      policyResult: policyJson.result,
      expectedTokenId,
      expectedExpiresOn: body.result.expires_on,
      accountId: this.cloudflareAccountId,
      workerName,
      allowedPermissionGroups: policy.allowedCfPermissionGroups || ALLOWED_CF_PERMISSION_GROUPS,
    })

    // 3. Real effective-scope negative capability probes with the deploy token
    const deniedCapabilities = []
    for (const probe of FORBIDDEN_CF_PROBE_PATHS) {
      const probeUrl = this._assertAllowedUrl(`${this.cloudflareApiBase}${probe.path(this.cloudflareAccountId)}`)
      const probeRes = await this.fetchImpl(probeUrl, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: authHeaders,
      })
      // Always drain response body so HTTP/1.1 keep-alive connections are returned cleanly to the pool.
      await readResponseText(probeRes)
      check(
        probeRes.status === 401 || probeRes.status === 403,
        `Cloudflare deploy token unexpectedly permitted or failed to deny forbidden capability "${probe.name}" (HTTP ${probeRes.status})`,
        'EXCESSIVE_PRIVILEGE'
      )
      deniedCapabilities.push(probe.name)
    }

    // 4. Positive target-script settings probe confirming least-privilege Worker reachability & $0 settings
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
      verifiedDeniedCapabilities: deniedCapabilities,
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

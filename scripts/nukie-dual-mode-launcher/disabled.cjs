'use strict'

/**
 * RBLVNT NUKie Dual-Mode Release Runner Launcher (MR02 / #311)
 *
 * Reuses the existing, verified \RBLVNT-Disabled-Runner scheduled task (rblvnt-runner,
 * S4U/Limited, Node 24, MultipleInstances=IgnoreNew) with direct in-process execution
 * via release-runner-cli.mjs's exported startReleaseRunnerCli() and shutdown().
 *
 * Security invariants:
 * - Zero child processes: exiting/killing this process terminates the HTTP listener,
 *   SQLite handles, and in-memory tokens atomically (zero orphaned children).
 * - Disabled by default (RELEASE_DISPATCHER_ENABLED=false), including after restart,
 *   crash, interruption, or any missing/expired/invalid/replayed window ticket.
 * - Bounded enabled mode (<= 840s measured from process start, including startup) is
 *   entered ONLY with a short-lived (<= 15 min), single-use release-window.json signed
 *   by an active approver (rebelventures) or owner (sergio-owner) identity in state.sqlite.
 * - Requestor (geministeve) self-activation is unconditionally rejected (SELF_ACTIVATION_FORBIDDEN).
 * - Nonce is atomically burned in state.sqlite (BEGIN IMMEDIATE) and release-window.json
 *   is deleted BEFORE calling startReleaseRunnerCli() in enabled mode.
 * - Hard-pins PR #68 commit 1ef66ec64bf97523c0456a1264c0e51626180a46, all 7 .mjs SHA-256
 *   hashes, and 6-file Manifest6 077530f7890f5102... BEFORE dynamic import().
 * - Scrubs process.env in-place BEFORE import(); passes *_FILE paths only (zero inline secrets).
 * - 100% compatible with accepted PR #69 Reconcile-NUKie-PR68.ps1 & Verify-NUKie-Disabled.ps1
 *   (--print-manifest, --check-config, and default disabled mode).
 */

const crypto = require('node:crypto')
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const { spawnSync } = require('node:child_process')
const { pathToFileURL } = require('node:url')
const { DatabaseSync } = require('node:sqlite')
const { Worker } = require('node:worker_threads')

const DEFAULT_CODE_ROOT = 'C:\\opt\\rblvnt-release-runner'
const DEFAULT_DATA_ROOT = 'C:\\ProgramData\\rblvnt-release-runner'
const DEFAULT_RUNNER_HOST = '127.0.0.1'
const DEFAULT_RUNNER_PORT = 8788
const WINDOW_SCHEMA_VERSION = 'rblvnt-release-window-v1'
const MAX_WINDOW_RUNTIME_SEC = 840
const MAX_WINDOW_TTL_MS = 15 * 60 * 1000
const MAX_CLOCK_SKEW_MS = 60 * 1000
const DEFAULT_SHUTDOWN_GRACE_MS = 10 * 1000

const PINNED_COMMIT_SHA = '1ef66ec64bf97523c0456a1264c0e51626180a46'
const PINNED_MANIFEST_SHA256 = '077530f7890f510210eddc5b4f3fc1ea5733c18b7366bc1459fe63d006b85bd1'
const PINNED_CLI_SHA256 = 'a20a829a52eea9370678c6b495198724316819d24356880acd303523f7153f04'

const TRUSTED_RUNNER_PINS = Object.freeze([
  ['release-dispatcher.mjs', 'eaeeb407e98009d40029c1628fcd35e937c0a538d5b4f5ecc2fc784b3c08b91d'],
  ['release-identities.mjs', '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'],
  ['release-credentials.mjs', 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'],
  ['release-adapters.mjs', 'fe112695743ea750ddbb7d434b972d8e3396ab2ab4eb7fda144e443e38f446db'],
  ['release-runner.mjs', 'f9e7b610619864425f2c8a7e84678f70024dff465cb604fb0378e769a9f057c8'],
  ['release-bootstrap-specs.mjs', 'd5c19030c5c41bebf0e309715b3a13db5c2c50329c40955bbec1d99ed3905433'],
])

const DEFAULT_GITHUB_APPS = Object.freeze({
  runnerAppId: '6434820',
  runnerInstallationId: '198588985',
  readerAppId: '6434857',
  readerInstallationId: '198590164',
})

const HEX32_RE = /^[a-f0-9]{32}$/i
const NONCE_RE = /^[A-Za-z0-9._:-]{12,128}$/
const WINDOW_ID_RE = /^[A-Za-z0-9._:-]{4,96}$/
const CF_WORKER_RES_RE = /^com\.cloudflare\.edge\.worker\.script\.[a-z0-9._-]+$/i
const ALWAYS_FORBIDDEN_ENV = ['NODE_OPTIONS', 'NODE_PATH', 'NODE_TLS_REJECT_UNAUTHORIZED']
const LIVE_ONLY_FORBIDDEN_ENV = ['NODE_EXTRA_CA_CERTS', 'NODE_DEBUG', 'NODE_USE_ENV_PROXY', 'SSLKEYLOGFILE']
const ALLOWED_WINDOW_KEYS = new Set([
  'schemaVersion', 'actor', 'role', 'windowId', 'nonce',
  'issuedAt', 'expiresAt', 'maxRuntimeSec', 'targetPort',
  'codeCommitSha', 'manifestSha256', 'signature',
])

function launcherError(code, message, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra })
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex')
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) return false
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

function assertRegularNonSymlinkFile(filePath, label, { minBytes = 1, maxBytes = 65536 } = {}) {
  if (!fs.existsSync(filePath)) {
    throw launcherError('PATH_MISSING', `Required ${label} missing: ${filePath}`)
  }
  const lst = fs.lstatSync(filePath)
  if (lst.isSymbolicLink()) {
    throw launcherError('SYMLINK_PROHIBITED', `Refusing symlink for ${label}: ${filePath}`)
  }
  if (!lst.isFile()) {
    throw launcherError('INVALID_FILE', `${label} must be a regular file: ${filePath}`)
  }
  try {
    fs.accessSync(filePath, fs.constants.R_OK)
  } catch {
    throw launcherError('FILE_UNREADABLE', `${label} is not readable by current account`)
  }
  if (lst.size < minBytes || lst.size > maxBytes) {
    throw launcherError('INVALID_FILE_SIZE', `${label} size (${lst.size}B) outside bounds [${minBytes}, ${maxBytes}]`)
  }
  return lst
}

function checkRuntimeAndScrubEnv({ env = process.env, syntheticMode = false, mutateInPlace = false } = {}) {
  if (!/^v24\./.test(process.version)) {
    throw launcherError('UNSUPPORTED_RUNTIME', `OS Node 24 required (got ${process.version})`)
  }
  const forbidden = syntheticMode ? ALWAYS_FORBIDDEN_ENV : [...ALWAYS_FORBIDDEN_ENV, ...LIVE_ONLY_FORBIDDEN_ENV]
  for (const key of forbidden) {
    if (String(env[key] || '').trim().length > 0) {
      throw launcherError('UNTRUSTED_RUNTIME_INJECTION', `Refusing launch with ${key} set in environment`)
    }
  }
  const baseEnv = {
    SystemDrive: env.SystemDrive || 'C:',
    SystemRoot: env.SystemRoot || 'C:\\Windows',
    WINDIR: env.WINDIR || 'C:\\Windows',
    PATH: 'C:\\Windows\\System32',
    TEMP: env.TEMP || 'C:\\Windows\\Temp',
    TMP: env.TMP || 'C:\\Windows\\Temp',
  }
  if (mutateInPlace) {
    for (const k of Object.keys(env)) {
      if (!(k in baseEnv)) delete env[k]
    }
    Object.assign(env, baseEnv)
  }
  return baseEnv
}

function verifyCodePins(codeRoot = DEFAULT_CODE_ROOT) {
  if (!fs.existsSync(codeRoot)) {
    throw launcherError('UNTRUSTED_CODE_ROOT', `Code root missing: ${codeRoot}`)
  }
  if (fs.lstatSync(codeRoot).isSymbolicLink()) {
    throw launcherError('SYMLINK_PROHIBITED', `Refusing symlink code root: ${codeRoot}`)
  }
  const scriptsDir = path.join(codeRoot, 'scripts')
  if (!fs.existsSync(scriptsDir) || fs.lstatSync(scriptsDir).isSymbolicLink()) {
    throw launcherError('UNTRUSTED_CODE_ROOT', 'Pinned scripts directory missing or symlink')
  }
  const realRoot = fs.realpathSync(codeRoot)
  const realScripts = fs.realpathSync(scriptsDir)
  if (path.relative(realRoot, realScripts) !== 'scripts') {
    throw launcherError('UNTRUSTED_CODE_ROOT', 'Resolved scripts directory escapes pinned code root')
  }

  const manifestEntries = []
  for (const [fileName, expectedHash] of TRUSTED_RUNNER_PINS) {
    const full = path.join(realScripts, fileName)
    assertRegularNonSymlinkFile(full, fileName, { minBytes: 100, maxBytes: 512 * 1024 })
    const actualHash = sha256File(full)
    if (actualHash !== expectedHash) {
      throw launcherError('CODE_PIN_MISMATCH', `SHA-256 mismatch for ${fileName}`)
    }
    manifestEntries.push([fileName, actualHash])
  }
  const computedManifest = crypto.createHash('sha256').update(JSON.stringify(manifestEntries), 'utf8').digest('hex')
  if (computedManifest !== PINNED_MANIFEST_SHA256) {
    throw launcherError('CODE_PIN_MISMATCH', 'Computed 6-file manifest SHA-256 does not match pinned PR #68 hash')
  }

  const cliPath = path.join(realScripts, 'release-runner-cli.mjs')
  assertRegularNonSymlinkFile(cliPath, 'release-runner-cli.mjs', { minBytes: 100, maxBytes: 512 * 1024 })
  if (sha256File(cliPath) !== PINNED_CLI_SHA256) {
    throw launcherError('CODE_PIN_MISMATCH', 'SHA-256 mismatch for release-runner-cli.mjs')
  }

  return {
    realRoot,
    realScripts,
    cliPath,
    commitSha: PINNED_COMMIT_SHA,
    manifestSha256: computedManifest,
    cliSha256: PINNED_CLI_SHA256,
  }
}

function resolveContainedPath(rawCandidate, rootDir, label) {
  const resolved = path.resolve(rawCandidate)
  const rel = path.relative(path.resolve(rootDir), resolved)
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw launcherError('UNSAFE_PATH', `${label} must reside under ${rootDir}`)
  }
  return resolved
}

function inspectWindowsIdentity({ whoamiFn = null } = {}) {
  if (typeof whoamiFn === 'function') return whoamiFn()
  const uRes = spawnSync('whoami.exe', [], { encoding: 'utf8', windowsHide: true })
  const gRes = spawnSync('whoami.exe', ['/groups'], { encoding: 'utf8', windowsHide: true })
  if (uRes.status !== 0 || gRes.status !== 0) {
    throw launcherError('IDENTITY_CHECK_FAILED', 'Unable to inspect Windows execution identity via whoami.exe')
  }
  const account = String(uRes.stdout || '').trim()
  const groupsOut = String(gRes.stdout || '')
  const isSystem = /^nt authority\\system$/i.test(account) || /\bS-1-5-18\b/.test(groupsOut)
  const adminLine = groupsOut.split(/\r?\n/).find(l => /\bS-1-5-32-544\b/.test(l)) || ''
  const isAdmin = Boolean(adminLine && /Enabled group/i.test(adminLine) && !/Group used for deny only/i.test(adminLine))
  return { account, isAdmin, isSystem }
}

function assertRestrictedEnabledContext({ syntheticMode = false, expectedAccount = 'rblvnt-runner', identityProbe = null } = {}) {
  const id = inspectWindowsIdentity({ whoamiFn: identityProbe })
  if (id.isSystem) {
    throw launcherError('PRIVILEGED_CONTEXT_PROHIBITED', 'Refusing enabled execution as NT AUTHORITY\\SYSTEM')
  }
  if (id.isAdmin) {
    throw launcherError('PRIVILEGED_CONTEXT_PROHIBITED', 'Refusing enabled execution with enabled Administrators (S-1-5-32-544) privileges')
  }
  if (!syntheticMode) {
    const shortName = String(id.account || '').split('\\').pop().toLowerCase()
    if (shortName !== String(expectedAccount).toLowerCase()) {
      throw launcherError('RESTRICTED_ACCOUNT_REQUIRED', `Enabled window must execute as "${expectedAccount}" (observed "${id.account}")`)
    }
  }
  return id
}

function canonicalWindowPayload(ticket) {
  return [
    'RELEASE_WINDOW_V1',
    String(ticket.actor || ''),
    String(ticket.role || ''),
    String(ticket.windowId || ''),
    String(ticket.nonce || ''),
    String(ticket.issuedAt || ''),
    String(ticket.expiresAt || ''),
    String(ticket.maxRuntimeSec),
    String(ticket.targetPort),
    String(ticket.codeCommitSha || ''),
    String(ticket.manifestSha256 || ''),
  ].join('\n')
}

function signWindowTicket({
  credential,
  actor,
  role,
  windowId,
  nonce,
  issuedAt,
  expiresAt,
  maxRuntimeSec = MAX_WINDOW_RUNTIME_SEC,
  targetPort = DEFAULT_RUNNER_PORT,
  codeCommitSha = PINNED_COMMIT_SHA,
  manifestSha256 = PINNED_MANIFEST_SHA256,
}) {
  const body = {
    schemaVersion: WINDOW_SCHEMA_VERSION,
    actor,
    role,
    windowId,
    nonce,
    issuedAt,
    expiresAt,
    maxRuntimeSec,
    targetPort,
    codeCommitSha,
    manifestSha256,
  }
  const signature = crypto.createHmac('sha256', credential).update(canonicalWindowPayload(body), 'utf8').digest('hex')
  return { ...body, signature }
}

/**
 * Verifies a single-use, independently signed release-window ticket against existing
 * state.sqlite release_identities, atomically burns its nonce in release_request_nonces
 * (BEGIN IMMEDIATE), and unlinks the ticket file BEFORE enabled startup.
 */
function verifyAndConsumeWindowTicket({
  ticketPath,
  dbPath,
  expectedPort = DEFAULT_RUNNER_PORT,
  syntheticMode = false,
  nowMs = Date.now(),
  unlinkFn = p => fs.unlinkSync(p),
}) {
  assertRegularNonSymlinkFile(ticketPath, 'release-window.json', { minBytes: 1, maxBytes: 16384 })
  let ticket
  try {
    ticket = JSON.parse(fs.readFileSync(ticketPath, 'utf8'))
  } catch {
    throw launcherError('WINDOW_MALFORMED', 'release-window.json is not valid JSON')
  }
  if (!ticket || typeof ticket !== 'object' || Array.isArray(ticket)) {
    throw launcherError('WINDOW_MALFORMED', 'release-window.json must be a JSON object')
  }
  for (const k of Object.keys(ticket)) {
    if (!ALLOWED_WINDOW_KEYS.has(k)) {
      throw launcherError(
        'WINDOW_SMUGGLED_RELEASE_FIELDS',
        `Disallowed field "${k}" in release-window.json (window tickets cannot carry release authorizations or extra fields)`
      )
    }
  }
  if (ticket.schemaVersion !== WINDOW_SCHEMA_VERSION) {
    throw launcherError('WINDOW_MALFORMED', `Invalid schemaVersion (expected ${WINDOW_SCHEMA_VERSION})`)
  }
  if (!WINDOW_ID_RE.test(String(ticket.windowId || ''))) {
    throw launcherError('WINDOW_MALFORMED', 'Invalid windowId format')
  }
  if (!NONCE_RE.test(String(ticket.nonce || ''))) {
    throw launcherError('WINDOW_MALFORMED', 'Invalid window nonce format')
  }
  if (ticket.role === 'requestor') {
    throw launcherError('SELF_ACTIVATION_FORBIDDEN', 'Requestor role cannot self-activate a production release window')
  }
  if (ticket.role !== 'approver' && ticket.role !== 'owner') {
    throw launcherError('WINDOW_ROLE_INVALID', `Disallowed window role: ${String(ticket.role)}`)
  }
  if (!Number.isInteger(ticket.maxRuntimeSec) || ticket.maxRuntimeSec < 1 || ticket.maxRuntimeSec > MAX_WINDOW_RUNTIME_SEC) {
    throw launcherError('WINDOW_RUNTIME_EXCEEDED', `maxRuntimeSec must be integer 1..${MAX_WINDOW_RUNTIME_SEC}`)
  }
  if (!Number.isInteger(ticket.targetPort) || ticket.targetPort !== expectedPort) {
    throw launcherError('WINDOW_PORT_MISMATCH', `targetPort (${ticket.targetPort}) does not match expected port (${expectedPort})`)
  }
  if (!syntheticMode && ticket.targetPort !== DEFAULT_RUNNER_PORT) {
    throw launcherError('WINDOW_PORT_MISMATCH', 'Live release window must target port 8788')
  }
  if (ticket.codeCommitSha !== PINNED_COMMIT_SHA || ticket.manifestSha256 !== PINNED_MANIFEST_SHA256) {
    throw launcherError('WINDOW_PIN_MISMATCH', 'Window ticket codeCommitSha or manifestSha256 does not match pinned PR #68 release')
  }

  const issuedMs = Date.parse(String(ticket.issuedAt || ''))
  const expiresMs = Date.parse(String(ticket.expiresAt || ''))
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    throw launcherError('WINDOW_MALFORMED', 'Invalid issuedAt or expiresAt timestamps')
  }
  if (expiresMs - issuedMs > MAX_WINDOW_TTL_MS) {
    throw launcherError('WINDOW_TTL_EXCEEDED', `Window ticket TTL exceeds maximum ${MAX_WINDOW_TTL_MS / 60000} minutes`)
  }
  if (issuedMs > nowMs + MAX_CLOCK_SKEW_MS) {
    throw launcherError('WINDOW_NOT_YET_VALID', 'Window ticket issuedAt is in the future')
  }
  if (nowMs >= expiresMs) {
    throw launcherError('WINDOW_EXPIRED', 'Window ticket has expired')
  }
  if (!/^[a-f0-9]{64}$/i.test(String(ticket.signature || ''))) {
    throw launcherError('WINDOW_SIGNATURE_INVALID', 'Malformed window ticket signature')
  }

  if (!fs.existsSync(dbPath)) {
    throw launcherError('STATE_DB_MISSING', `Durable identity database missing: ${dbPath}`)
  }
  const db = new DatabaseSync(dbPath)
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    db.exec('BEGIN IMMEDIATE')
    try {
      const row = db.prepare(`
        SELECT actor, role, hmac_key_hex, expires_at_ms, revoked_at
        FROM release_identities WHERE actor = ?
      `).get(String(ticket.actor || ''))

      if (!row) {
        throw launcherError('WINDOW_IDENTITY_UNKNOWN', `Unknown window signer actor: ${String(ticket.actor || '')}`)
      }
      if (row.role === 'requestor') {
        throw launcherError('SELF_ACTIVATION_FORBIDDEN', `Requestor actor "${row.actor}" cannot self-activate a release window`)
      }
      if (row.role !== ticket.role || (row.role !== 'approver' && row.role !== 'owner')) {
        throw launcherError('WINDOW_ROLE_INVALID', `Signer role mismatch for actor "${row.actor}"`)
      }
      if (row.revoked_at) {
        throw launcherError('WINDOW_IDENTITY_REVOKED', `Signer identity "${row.actor}" has been revoked`)
      }
      if (!Number.isFinite(row.expires_at_ms) || nowMs >= row.expires_at_ms) {
        throw launcherError('WINDOW_IDENTITY_EXPIRED', `Signer identity "${row.actor}" has expired`)
      }

      const secret = Buffer.from(String(row.hmac_key_hex || ''), 'hex').toString('utf8')
      const expectedSig = crypto.createHmac('sha256', secret).update(canonicalWindowPayload(ticket), 'utf8').digest('hex')
      if (!safeEqualHex(expectedSig, String(ticket.signature).toLowerCase())) {
        throw launcherError('WINDOW_SIGNATURE_INVALID', 'Window ticket HMAC-SHA256 verification failed')
      }

      const nonceKey = `window:${ticket.nonce}`
      const dup = db.prepare('SELECT 1 AS seen FROM release_request_nonces WHERE actor = ? AND nonce = ?').get(row.actor, nonceKey)
      if (dup) {
        throw launcherError('WINDOW_REPLAY', `Window ticket nonce "${ticket.nonce}" was already consumed`)
      }
      db.prepare(`
        INSERT INTO release_request_nonces (actor, nonce, seen_at_ms, expires_at_ms)
        VALUES (?, ?, ?, ?)
      `).run(row.actor, nonceKey, nowMs, expiresMs + 86400000)

      db.exec('COMMIT')
    } catch (err) {
      try { db.exec('ROLLBACK') } catch {}
      throw err
    }
  } finally {
    db.close()
  }

  // Delete one-shot ticket file BEFORE enabling runtime so restart/crash ALWAYS returns to disabled!
  try {
    unlinkFn(ticketPath)
  } catch (err) {
    throw launcherError('WINDOW_CONSUME_FAILED', `Failed to delete consumed release-window.json before startup: ${err.message}`)
  }

  return {
    windowId: ticket.windowId,
    actor: ticket.actor,
    role: ticket.role,
    nonce: ticket.nonce,
    maxRuntimeSec: ticket.maxRuntimeSec,
    issuedAt: ticket.issuedAt,
    expiresAt: ticket.expiresAt,
    expiresAtMs: expiresMs,
    targetPort: ticket.targetPort,
  }
}

function validateProviderConfig({ codeRoot, dataRoot, providerConfigPath }) {
  assertRegularNonSymlinkFile(providerConfigPath, 'provider-config.json', { minBytes: 2, maxBytes: 16384 })
  let cfg
  try {
    cfg = JSON.parse(fs.readFileSync(providerConfigPath, 'utf8'))
  } catch {
    throw launcherError('INVALID_PROVIDER_CONFIG', 'provider-config.json is not valid JSON')
  }
  const paths = {
    githubRunnerKeyFile: path.join(codeRoot, 'github-keys', 'runner.pem'),
    githubReaderKeyFile: path.join(codeRoot, 'github-keys', 'reader.pem'),
    cfDeployTokenFile: path.join(codeRoot, 'cf-deploy', 'worker.txt'),
    cfDeployTokenIdFile: path.join(codeRoot, 'cf-deploy', 'token-id.txt'),
    cfPolicyVerifierTokenFile: path.join(codeRoot, 'cf-verifier', 'policy-read.txt'),
    labAuditTokenFile: path.join(dataRoot, 'secrets', 'lab-audit-token.txt'),
  }
  assertRegularNonSymlinkFile(paths.githubRunnerKeyFile, 'github-keys/runner.pem', { minBytes: 256, maxBytes: 32768 })
  assertRegularNonSymlinkFile(paths.githubReaderKeyFile, 'github-keys/reader.pem', { minBytes: 256, maxBytes: 32768 })
  assertRegularNonSymlinkFile(paths.cfDeployTokenFile, 'cf-deploy/worker.txt', { minBytes: 16, maxBytes: 4096 })
  assertRegularNonSymlinkFile(paths.cfDeployTokenIdFile, 'cf-deploy/token-id.txt', { minBytes: 32, maxBytes: 64 })
  assertRegularNonSymlinkFile(paths.cfPolicyVerifierTokenFile, 'cf-verifier/policy-read.txt', { minBytes: 16, maxBytes: 4096 })

  const tokenId = fs.readFileSync(paths.cfDeployTokenIdFile, 'utf8').trim()
  if (!HEX32_RE.test(tokenId)) {
    throw launcherError('INVALID_PROVIDER_CONFIG', 'cf-deploy/token-id.txt must contain a 32-hex Cloudflare token ID')
  }
  const cfAccountId = String(cfg.cloudflareAccountId || '').trim()
  const cfPermGroupId = String(cfg.cloudflareWorkerEditorPermissionGroupId || '').trim()
  const cfWorkerResKey = String(cfg.cloudflareWorkerResourceKey || '').trim()
  if (!HEX32_RE.test(cfAccountId) || !HEX32_RE.test(cfPermGroupId) || !CF_WORKER_RES_RE.test(cfWorkerResKey)) {
    throw launcherError('PROVIDER_CONFIG_MISSING', 'provider-config.json missing valid cloudflareAccountId, permissionGroupId, or workerResourceKey')
  }
  return {
    paths,
    meta: {
      githubAppId: String(cfg.githubAppId || DEFAULT_GITHUB_APPS.runnerAppId).trim(),
      githubInstallationId: String(cfg.githubInstallationId || DEFAULT_GITHUB_APPS.runnerInstallationId).trim(),
      githubReaderAppId: String(cfg.githubReaderAppId || DEFAULT_GITHUB_APPS.readerAppId).trim(),
      githubReaderInstallationId: String(cfg.githubReaderInstallationId || DEFAULT_GITHUB_APPS.readerInstallationId).trim(),
      cloudflareAccountId: cfAccountId,
      cloudflareTokenId: tokenId,
      cloudflareWorkerEditorPermissionGroupId: cfPermGroupId,
      cloudflareWorkerResourceKey: cfWorkerResKey,
    },
  }
}

const INDEPENDENT_WATCHDOG_SOURCE = `
'use strict';
const fs = require('node:fs');
const { parentPort, workerData } = require('node:worker_threads');
const delayMs = Math.max(0, Number(workerData.hardDeadlineMs) - Date.now());
const timer = setTimeout(() => {
  const receipt = {
    ok: false,
    windowId: workerData.windowId,
    actor: workerData.actor,
    role: workerData.role,
    stopReason: 'independent_os_thread_watchdog_abort',
    stoppedAtUtc: new Date().toISOString(),
    port: workerData.port,
    portClosed: false,
    returnedToDisabledDefault: !fs.existsSync(workerData.ticketPath),
    errorCode: 'INDEPENDENT_WATCHDOG_ABORT',
  };
  try { fs.writeFileSync(workerData.receiptPath, JSON.stringify(receipt, null, 2), 'utf8'); } catch {}
  try { fs.writeSync(2, JSON.stringify({ event: 'release_window_independent_watchdog_abort', ...receipt }) + '\\n'); } catch {}
  try { process.kill(workerData.targetPid, 'SIGKILL'); } catch {}
  process.exit(2);
}, delayMs);
parentPort.on('message', msg => {
  if (msg === 'disarm') {
    clearTimeout(timer);
    process.exit(0);
  }
});
parentPort.postMessage('armed');
`

function startIndependentWatchdog({ hardDeadlineMs, receiptPath, ticketPath, windowId, actor, role, port, targetPid = process.pid }) {
  return new Promise((resolve, reject) => {
    let settled = false
    const worker = new Worker(INDEPENDENT_WATCHDOG_SOURCE, {
      eval: true,
      workerData: { hardDeadlineMs, receiptPath, ticketPath, windowId, actor, role, port, targetPid },
    })
    const armTimeout = setTimeout(() => {
      if (settled) return
      settled = true
      try { worker.terminate() } catch {}
      reject(launcherError('WATCHDOG_ARM_TIMEOUT', 'Independent OS-thread watchdog failed to arm within 5000ms'))
    }, 5000)
    worker.once('message', msg => {
      if (msg === 'armed' && !settled) {
        settled = true
        clearTimeout(armTimeout)
        resolve({
          worker,
          disarm: async () => {
            try { worker.postMessage('disarm') } catch {}
            try { await worker.terminate() } catch {}
          },
        })
      }
    })
    worker.once('error', err => {
      if (!settled) {
        settled = true
        clearTimeout(armTimeout)
        reject(launcherError('WATCHDOG_ARM_FAILED', `Independent watchdog failed to start: ${err.message}`))
      }
    })
    worker.once('exit', code => {
      if (!settled) {
        settled = true
        clearTimeout(armTimeout)
        reject(launcherError('WATCHDOG_EXITED_EARLY', `Independent watchdog exited before arming (${code})`))
      }
    })
  })
}

function checkPortClosed(port = DEFAULT_RUNNER_PORT, timeoutMs = 1500) {
  return new Promise(resolve => {
    const sock = new net.Socket()
    let done = false
    const finish = res => {
      if (done) return
      done = true
      try { sock.destroy() } catch {}
      resolve(res)
    }
    sock.setTimeout(timeoutMs)
    sock.once('connect', () => finish({ closed: false, detail: 'connected_open' }))
    sock.once('timeout', () => finish({ closed: false, detail: 'timeout' }))
    sock.once('error', err => {
      if (err && err.code === 'ECONNREFUSED') finish({ closed: true, detail: 'ECONNREFUSED' })
      else finish({ closed: false, detail: err?.code || err?.message || 'socket_error' })
    })
    sock.connect(port, DEFAULT_RUNNER_HOST)
  })
}

async function runDualModeLauncher({
  codeRoot = DEFAULT_CODE_ROOT,
  dataRoot = DEFAULT_DATA_ROOT,
  dbPathArg = '',
  port = DEFAULT_RUNNER_PORT,
  passthroughFlags = [],
  syntheticMode = false,
  endpointOverrides = {},
  shutdownGraceMs = DEFAULT_SHUTDOWN_GRACE_MS,
  identityProbe = null,
  portChecker = checkPortClosed,
  cliStarter = null,
  onExit = code => process.exit(code),
  stdout = process.stdout,
  stderr = process.stderr,
  processStartMs = Date.now(),
  mutateProcessEnv = false,
} = {}) {
  const baseEnv = checkRuntimeAndScrubEnv({ env: process.env, syntheticMode, mutateInPlace: mutateProcessEnv })
  const pins = verifyCodePins(codeRoot)

  const resolvedDataRoot = path.resolve(dataRoot)
  const dbPath = resolveContainedPath(dbPathArg || path.join(resolvedDataRoot, 'state.sqlite'), resolvedDataRoot, 'State DB path')
  const labAuditTokenFile = path.join(resolvedDataRoot, 'secrets', 'lab-audit-token.txt')
  assertRegularNonSymlinkFile(labAuditTokenFile, 'RELEASE_LAB_AUDIT_TOKEN_FILE', {
    minBytes: syntheticMode ? 16 : 40,
    maxBytes: syntheticMode ? 512 : 256,
  })

  const baseRunnerEnv = {
    ...baseEnv,
    RELEASE_DISPATCHER_ENABLED: 'false',
    RELEASE_TRUSTED_RUNNER: 'true',
    RELEASE_RUNNER_HOST: DEFAULT_RUNNER_HOST,
    RELEASE_RUNNER_PORT: String(port),
    RELEASE_TRUSTED_CODE_ROOT: pins.realRoot,
    RELEASE_TRUSTED_COMMIT_SHA: pins.commitSha,
    RELEASE_TRUSTED_MANIFEST_SHA256: pins.manifestSha256,
    RELEASE_STATE_DB_PATH: dbPath,
    RELEASE_LAB_AUDIT_TOKEN_FILE: labAuditTokenFile,
    RELEASE_LAB_BASE_URL: 'https://agents.rblvnt.com',
    RELEASE_LAB_PARENT_TICKET: '311',
  }

  const startCli = cliStarter || (async opts => {
    const mod = await import(pathToFileURL(pins.cliPath).href)
    return mod.startReleaseRunnerCli(opts)
  })

  // 1. Read-only PR #69 diagnostic flags (--print-manifest, --check-config) ALWAYS stay disabled & never touch tickets!
  if (passthroughFlags.length > 0) {
    const res = await startCli({ env: baseRunnerEnv, argv: passthroughFlags, stdout })
    return { mode: 'diagnostic', exited: true, code: res?.code ?? 0 }
  }

  // 2. Check for single-use signed release-window.json
  const ticketPath = path.join(resolvedDataRoot, 'release-window.json')
  const receiptPath = path.join(resolvedDataRoot, 'shutdown-receipt.json')
  const hasTicket = fs.existsSync(ticketPath)

  // 2A. DEFAULT MODE: Disabled (RELEASE_DISPATCHER_ENABLED=false)
  if (!hasTicket) {
    const handle = await startCli({ env: baseRunnerEnv, argv: [], stdout })
    let stopping = false
    const stopDisabled = async reason => {
      if (stopping) return
      stopping = true
      try {
        await handle.shutdown()
        onExit(0)
      } catch (err) {
        stderr.write(JSON.stringify({ event: 'disabled_shutdown_failed', reason, error: err?.message || String(err) }) + '\n')
        onExit(1)
      }
    }
    process.once('SIGINT', () => stopDisabled('sigint'))
    process.once('SIGTERM', () => stopDisabled('sigterm'))
    return { mode: 'disabled', handle, stop: stopDisabled }
  }

  // 2B. BOUNDED ENABLED WINDOW MODE (single-use signed ticket required; fails closed on any defect)
  assertRestrictedEnabledContext({ syntheticMode, identityProbe })
  const windowInfo = verifyAndConsumeWindowTicket({
    ticketPath,
    dbPath,
    expectedPort: port,
    syntheticMode,
    nowMs: Date.now(),
  })

  const providerConfigPath = path.join(pins.realRoot, 'provider-config.json')
  const { paths: secretPaths, meta } = validateProviderConfig({
    codeRoot: pins.realRoot,
    dataRoot: resolvedDataRoot,
    providerConfigPath,
  })

  const prePort = await portChecker(port, 1500)
  if (!prePort.closed) {
    throw launcherError('PORT_IN_USE', `Refusing enabled startup: ${DEFAULT_RUNNER_HOST}:${port} is already open (${prePort.detail})`)
  }

  // Startup-inclusive bounded deadline (<= 840s from processStartMs AND <= ticket.expiresAt).
  // Graceful shutdown starts effectiveGraceMs BEFORE hardDeadlineMs; independent OS-thread
  // watchdog terminates the entire process at hardDeadlineMs even if the main event loop blocks!
  const hardDeadlineMs = Math.min(processStartMs + windowInfo.maxRuntimeSec * 1000, windowInfo.expiresAtMs)
  const remainingTotalMs = hardDeadlineMs - Date.now()
  if (remainingTotalMs <= 0) {
    throw launcherError('WINDOW_EXPIRED_DURING_STARTUP', 'Release window deadline elapsed before server startup')
  }
  const effectiveGraceMs = Math.min(shutdownGraceMs, Math.max(200, Math.floor(remainingTotalMs * 0.25)))
  const gracefulAtMs = Math.max(Date.now(), hardDeadlineMs - effectiveGraceMs)

  // Arm independent OS-thread watchdog BEFORE starting enabled runtime (fails closed if arming fails!)
  const watchdog = await startIndependentWatchdog({
    hardDeadlineMs,
    receiptPath,
    ticketPath,
    windowId: windowInfo.windowId,
    actor: windowInfo.actor,
    role: windowInfo.role,
    port,
    targetPid: process.pid,
  })

  const enabledEnv = {
    ...baseRunnerEnv,
    RELEASE_DISPATCHER_ENABLED: 'true',
    RELEASE_GITHUB_APP_ID: meta.githubAppId,
    RELEASE_GITHUB_INSTALLATION_ID: meta.githubInstallationId,
    RELEASE_GITHUB_PRIVATE_KEY_FILE: secretPaths.githubRunnerKeyFile,
    RELEASE_GITHUB_READER_APP_ID: meta.githubReaderAppId,
    RELEASE_GITHUB_READER_INSTALLATION_ID: meta.githubReaderInstallationId,
    RELEASE_GITHUB_READER_PRIVATE_KEY_FILE: secretPaths.githubReaderKeyFile,
    RELEASE_CLOUDFLARE_ACCOUNT_ID: meta.cloudflareAccountId,
    RELEASE_CLOUDFLARE_TOKEN_ID: meta.cloudflareTokenId,
    RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID: meta.cloudflareWorkerEditorPermissionGroupId,
    RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY: meta.cloudflareWorkerResourceKey,
    RELEASE_CLOUDFLARE_API_TOKEN_FILE: secretPaths.cfDeployTokenFile,
    RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN_FILE: secretPaths.cfPolicyVerifierTokenFile,
    RELEASE_CLOUDFLARE_RO_TOKEN_FILE: secretPaths.cfPolicyVerifierTokenFile,
  }
  if (syntheticMode) {
    for (const k of ['RELEASE_GITHUB_API_BASE', 'RELEASE_CLOUDFLARE_API_BASE', 'RELEASE_WORKER_ORIGIN', 'RELEASE_PAGES_ORIGIN', 'RELEASE_LAB_BASE_URL']) {
      if (endpointOverrides[k]) enabledEnv[k] = String(endpointOverrides[k])
    }
  }

  let handle
  try {
    handle = await startCli({ env: enabledEnv, argv: [], stdout })
  } catch (err) {
    await watchdog.disarm()
    throw err
  }

  let shuttingDown = false
  let deadlineTimer = null
  const shutdownEnabled = async reason => {
    if (shuttingDown) return null
    shuttingDown = true
    if (deadlineTimer) clearTimeout(deadlineTimer)

    // Layer 2 main-loop grace watchdog (independent OS-thread watchdog remains armed until disarmed after clean shutdown!)
    let abortFired = false
    const abortTimer = setTimeout(async () => {
      abortFired = true
      const abortReceipt = {
        ok: false,
        windowId: windowInfo.windowId,
        actor: windowInfo.actor,
        role: windowInfo.role,
        stopReason: `${reason}_hard_abort_watchdog`,
        stoppedAtUtc: new Date().toISOString(),
        port,
        portClosed: false,
        returnedToDisabledDefault: !fs.existsSync(ticketPath),
        errorCode: 'SHUTDOWN_HUNG_ABORTED',
      }
      try { fs.writeFileSync(receiptPath, JSON.stringify(abortReceipt, null, 2), 'utf8') } catch {}
      stderr.write(JSON.stringify({ event: 'release_window_hard_abort', ...abortReceipt }) + '\n')
      await watchdog.disarm()
      onExit(2)
    }, effectiveGraceMs)

    let shutdownError = null
    try {
      await handle.shutdown()
    } catch (err) {
      shutdownError = err?.message || String(err)
    }
    clearTimeout(abortTimer)
    if (abortFired) return null

    const postPort = await portChecker(port, 2000)
    const returnedToDisabledDefault = !fs.existsSync(ticketPath)
    const ok = !shutdownError && postPort.closed && returnedToDisabledDefault
    const errorCode = ok ? null
      : shutdownError ? 'SHUTDOWN_FAILED'
      : !postPort.closed ? 'STOP_PORT_STILL_OPEN'
      : 'WINDOW_TICKET_STILL_PRESENT'

    const receipt = {
      ok,
      windowId: windowInfo.windowId,
      actor: windowInfo.actor,
      role: windowInfo.role,
      stopReason: reason,
      stoppedAtUtc: new Date().toISOString(),
      port,
      portClosed: postPort.closed,
      portDetail: postPort.detail,
      returnedToDisabledDefault,
      shutdownError,
      errorCode,
    }
    try { fs.writeFileSync(receiptPath, JSON.stringify(receipt, null, 2), 'utf8') } catch {}
    stdout.write(JSON.stringify({ event: 'release_window_closed', ...receipt }) + '\n')
    await watchdog.disarm()
    onExit(ok ? 0 : 1)
    return receipt
  }

  deadlineTimer = setTimeout(() => { shutdownEnabled('bounded_max_runtime_reached') }, Math.max(0, gracefulAtMs - Date.now()))
  process.once('SIGINT', () => shutdownEnabled('sigint'))
  process.once('SIGTERM', () => shutdownEnabled('sigterm'))

  const readyEvent = {
    event: 'release_window_active',
    ok: true,
    windowId: windowInfo.windowId,
    actor: windowInfo.actor,
    role: windowInfo.role,
    host: DEFAULT_RUNNER_HOST,
    port: handle.port || port,
    maxRuntimeSec: windowInfo.maxRuntimeSec,
    startedAtUtc: new Date(processStartMs).toISOString(),
    gracefulShutdownAtUtc: new Date(gracefulAtMs).toISOString(),
    deadlineUtc: new Date(hardDeadlineMs).toISOString(),
    independentWatchdogArmed: true,
  }
  stdout.write(JSON.stringify(readyEvent) + '\n')
  return { mode: 'enabled_window', handle, windowInfo, readyEvent, watchdog, stop: shutdownEnabled }
}

function parseCliArgs(argv) {
  const getFlag = name => {
    const i = argv.indexOf(name)
    return i >= 0 && i + 1 < argv.length ? argv[i + 1] : ''
  }
  const hasExplicitDb = argv.length > 0 && !argv[0].startsWith('--')
  const syntheticMode = argv.includes('--synthetic-mode')
  const passthroughFlags = (hasExplicitDb ? argv.slice(1) : argv).filter(f => f === '--check-config' || f === '--print-manifest')
  const codeRoot = syntheticMode && getFlag('--code-root') ? getFlag('--code-root') : DEFAULT_CODE_ROOT
  const dataRoot = syntheticMode && getFlag('--data-root') ? getFlag('--data-root') : DEFAULT_DATA_ROOT
  const port = syntheticMode && getFlag('--port') ? Number(getFlag('--port')) : DEFAULT_RUNNER_PORT
  const shutdownGraceMs = syntheticMode && getFlag('--shutdown-grace-ms') ? Number(getFlag('--shutdown-grace-ms')) : DEFAULT_SHUTDOWN_GRACE_MS
  const endpointOverrides = {}
  if (syntheticMode) {
    for (const [flag, key] of [
      ['--github-api-base', 'RELEASE_GITHUB_API_BASE'],
      ['--cloudflare-api-base', 'RELEASE_CLOUDFLARE_API_BASE'],
      ['--worker-origin', 'RELEASE_WORKER_ORIGIN'],
      ['--pages-origin', 'RELEASE_PAGES_ORIGIN'],
      ['--lab-base-url', 'RELEASE_LAB_BASE_URL'],
    ]) {
      const v = getFlag(flag)
      if (v) endpointOverrides[key] = v
    }
  }
  return {
    dbPathArg: hasExplicitDb ? argv[0] : '',
    codeRoot,
    dataRoot,
    port,
    shutdownGraceMs,
    syntheticMode,
    passthroughFlags,
    endpointOverrides,
  }
}

if (require.main === module) {
  const processStartMs = Date.now()
  const opts = parseCliArgs(process.argv.slice(2))
  runDualModeLauncher({ ...opts, processStartMs, mutateProcessEnv: true })
    .then(res => {
      if (res && res.exited) process.exit(res.code)
    })
    .catch(err => {
      const code = err?.code || 'LAUNCHER_FAILED'
      const ev = String(code).startsWith('WINDOW_') || code === 'SELF_ACTIVATION_FORBIDDEN'
        ? 'release_window_rejected'
        : 'dual_mode_launcher_blocked'
      process.stderr.write(JSON.stringify({ event: ev, errorCode: code, error: err?.message || String(err) }) + '\n')
      process.exit(1)
    })
}

module.exports = {
  DEFAULT_CODE_ROOT,
  DEFAULT_DATA_ROOT,
  DEFAULT_RUNNER_HOST,
  DEFAULT_RUNNER_PORT,
  WINDOW_SCHEMA_VERSION,
  MAX_WINDOW_RUNTIME_SEC,
  MAX_WINDOW_TTL_MS,
  PINNED_COMMIT_SHA,
  PINNED_MANIFEST_SHA256,
  PINNED_CLI_SHA256,
  TRUSTED_RUNNER_PINS,
  assertRestrictedEnabledContext,
  canonicalWindowPayload,
  checkPortClosed,
  checkRuntimeAndScrubEnv,
  runDualModeLauncher,
  signWindowTicket,
  startIndependentWatchdog,
  validateProviderConfig,
  verifyAndConsumeWindowTicket,
  verifyCodePins,
}

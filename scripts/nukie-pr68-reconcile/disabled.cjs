'use strict'

/**
 * RBLVNT NUKie Disabled Staging Launcher (MR02 / #311 / PR #68)
 *
 * - Hard-pins merged PR #68 commit 1ef66ec64bf97523c0456a1264c0e51626180a46.
 * - Independently verifies all 7 staged .mjs script SHA-256 hashes AND the
 *   6-file TRUSTED_RUNNER_FILES Manifest SHA-256 before spawning Node 24.
 * - Explicitly forces RELEASE_DISPATCHER_ENABLED=false (#420 HOLD) and
 *   loopback-only binding (127.0.0.1:8788).
 * - Wires RELEASE_LAB_AUDIT_TOKEN_FILE without reading, logging, or exposing
 *   the token value and strips any inline RELEASE_LAB_AUDIT_TOKEN variable.
 * - Zero provider activation or outbound network calls in disabled mode.
 */

const crypto = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { spawn } = require('node:child_process')

const CODE_ROOT = 'C:\\opt\\rblvnt-release-runner'
const SCRIPTS_DIR = path.join(CODE_ROOT, 'scripts')
const CLI_PATH = path.join(SCRIPTS_DIR, 'release-runner-cli.mjs')
const DATA_ROOT = 'C:\\ProgramData\\rblvnt-release-runner'
const DEFAULT_DB_PATH = path.join(DATA_ROOT, 'state.sqlite')
const LAB_AUDIT_TOKEN_FILE = path.join(DATA_ROOT, 'secrets', 'lab-audit-token.txt')

const PINNED_COMMIT_SHA = '1ef66ec64bf97523c0456a1264c0e51626180a46'
const PINNED_MANIFEST_SHA256 = '077530f7890f510210eddc5b4f3fc1ea5733c18b7366bc1459fe63d006b85bd1'

// Exact TRUSTED_RUNNER_FILES order matching scripts/release-runner.mjs computeTrustedCodeManifest()
const TRUSTED_RUNNER_PINS = Object.freeze([
  ['release-dispatcher.mjs', 'eaeeb407e98009d40029c1628fcd35e937c0a538d5b4f5ecc2fc784b3c08b91d'],
  ['release-identities.mjs', '53a0d2cc6ee04f9ee40f6d62c0ed67908d28d9e73484a4fc943504fcaa5cd3fa'],
  ['release-credentials.mjs', 'f34470277bb4158d3940e2f5d99f1f236ed1e8b05701c3bab80d21d1f0d4c4aa'],
  ['release-adapters.mjs', 'fe112695743ea750ddbb7d434b972d8e3396ab2ab4eb7fda144e443e38f446db'],
  ['release-runner.mjs', 'f9e7b610619864425f2c8a7e84678f70024dff465cb604fb0378e769a9f057c8'],
  ['release-bootstrap-specs.mjs', 'd5c19030c5c41bebf0e309715b3a13db5c2c50329c40955bbec1d99ed3905433'],
])
const PINNED_CLI_SHA256 = 'a20a829a52eea9370678c6b495198724316819d24356880acd303523f7153f04'

function failClosed(code, message) {
  process.stderr.write(JSON.stringify({
    event: 'disabled_launcher_blocked',
    errorCode: code,
    error: message,
  }) + '\n')
  process.exit(1)
}

function sha256File(filePath) {
  const buf = fs.readFileSync(filePath)
  return crypto.createHash('sha256').update(buf).digest('hex')
}

function verifyCodePins() {
  if (process.env.NODE_OPTIONS && process.env.NODE_OPTIONS.trim().length > 0) {
    failClosed('UNTRUSTED_RUNTIME_INJECTION', 'Refusing launch with NODE_OPTIONS set')
  }

  const realRoot = fs.realpathSync(CODE_ROOT)
  const realScripts = fs.realpathSync(SCRIPTS_DIR)
  if (path.relative(realRoot, realScripts) !== 'scripts') {
    failClosed('UNTRUSTED_CODE_ROOT', 'Resolved scripts directory does not match pinned code root')
  }

  const manifestEntries = []
  for (const [fileName, expectedHash] of TRUSTED_RUNNER_PINS) {
    const fullPath = path.join(realScripts, fileName)
    if (!fs.existsSync(fullPath)) {
      failClosed('CODE_PIN_MISSING', `Missing pinned runner script: ${fileName}`)
    }
    const actualHash = sha256File(fullPath)
    if (actualHash !== expectedHash) {
      failClosed('CODE_PIN_MISMATCH', `SHA-256 mismatch for ${fileName}`)
    }
    manifestEntries.push([fileName, actualHash])
  }

  const computedManifest = crypto
    .createHash('sha256')
    .update(JSON.stringify(manifestEntries), 'utf8')
    .digest('hex')
  if (computedManifest !== PINNED_MANIFEST_SHA256) {
    failClosed('CODE_PIN_MISMATCH', 'Computed 6-file manifest SHA-256 does not match pinned PR #68 hash')
  }

  if (!fs.existsSync(CLI_PATH)) {
    failClosed('CODE_PIN_MISSING', 'Missing release-runner-cli.mjs')
  }
  const actualCliHash = sha256File(CLI_PATH)
  if (actualCliHash !== PINNED_CLI_SHA256) {
    failClosed('CODE_PIN_MISMATCH', 'SHA-256 mismatch for release-runner-cli.mjs')
  }
}

function verifyAuditTokenFileReadable() {
  // Confirm protected file exists and is readable by this account without reading or exposing bytes.
  let stat
  try {
    stat = fs.statSync(LAB_AUDIT_TOKEN_FILE)
    fs.accessSync(LAB_AUDIT_TOKEN_FILE, fs.constants.R_OK)
  } catch {
    failClosed('AUDIT_TOKEN_UNREADABLE', 'Protected RELEASE_LAB_AUDIT_TOKEN_FILE is missing or unreadable by runner account')
  }
  if (!stat.isFile() || stat.size < 40 || stat.size > 256) {
    failClosed('INVALID_AUDIT_TOKEN_FILE', 'Protected RELEASE_LAB_AUDIT_TOKEN_FILE failed file/size sanity check')
  }
}

function resolveDbPath(rawArg) {
  const candidate = rawArg && !rawArg.startsWith('--') ? rawArg : DEFAULT_DB_PATH
  const resolved = path.resolve(candidate)
  const rel = path.relative(path.resolve(DATA_ROOT), resolved)
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    failClosed('UNSAFE_STATE_DB_PATH', 'State DB path must reside under C:\\ProgramData\\rblvnt-release-runner')
  }
  return resolved
}

function main() {
  verifyCodePins()
  verifyAuditTokenFileReadable()

  const cliArgs = process.argv.slice(2)
  const hasExplicitDbArg = cliArgs.length > 0 && !cliArgs[0].startsWith('--')
  const dbPath = resolveDbPath(hasExplicitDbArg ? cliArgs[0] : null)
  const passthroughFlags = (hasExplicitDbArg ? cliArgs.slice(1) : cliArgs)
    .filter(flag => flag === '--check-config' || flag === '--print-manifest')

  // Minimal allowlisted child environment: zero inline secrets, NODE_OPTIONS stripped, disabled forced false.
  const childEnv = {
    SystemDrive: process.env.SystemDrive || 'C:',
    SystemRoot: process.env.SystemRoot || 'C:\\Windows',
    WINDIR: process.env.WINDIR || 'C:\\Windows',
    PATH: 'C:\\Windows\\System32',
    TEMP: process.env.TEMP || 'C:\\Windows\\Temp',
    TMP: process.env.TMP || 'C:\\Windows\\Temp',
    RELEASE_DISPATCHER_ENABLED: 'false',
    RELEASE_TRUSTED_RUNNER: 'true',
    RELEASE_RUNNER_HOST: '127.0.0.1',
    RELEASE_RUNNER_PORT: '8788',
    RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
    RELEASE_TRUSTED_COMMIT_SHA: PINNED_COMMIT_SHA,
    RELEASE_TRUSTED_MANIFEST_SHA256: PINNED_MANIFEST_SHA256,
    RELEASE_STATE_DB_PATH: dbPath,
    RELEASE_LAB_AUDIT_TOKEN_FILE: LAB_AUDIT_TOKEN_FILE,
    RELEASE_LAB_BASE_URL: 'https://agents.rblvnt.com',
    RELEASE_LAB_PARENT_TICKET: '311',
  }

  const child = spawn(process.execPath, [CLI_PATH, ...passthroughFlags], {
    cwd: CODE_ROOT,
    env: childEnv,
    stdio: 'inherit',
    windowsHide: true,
  })

  const forwardSignal = signal => {
    if (!child.killed) {
      try { child.kill(signal) } catch { /* ignore */ }
    }
  }
  process.on('SIGINT', () => forwardSignal('SIGINT'))
  process.on('SIGTERM', () => forwardSignal('SIGTERM'))

  child.on('error', err => {
    failClosed('CLI_SPAWN_FAILED', err.message || 'Failed to spawn release-runner-cli.mjs')
  })
  child.on('exit', (code, signal) => {
    if (signal) process.exit(1)
    process.exit(code == null ? 1 : code)
  })
}

main()

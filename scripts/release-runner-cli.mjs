#!/usr/bin/env node
/**
 * Minimal runnable Node 24 CLI entry point for the #311/#439 trusted release runner.
 *
 * - Disabled by default (RELEASE_DISPATCHER_ENABLED !== 'true'): listens strictly on
 *   loopback (127.0.0.1), exposes /healthz with durableState:true, and rejects all
 *   mutating endpoints with HTTP 503 DISPATCHER_DISABLED without requiring provider secrets.
 * - Requires a durable SQLite file path (RELEASE_STATE_DB_PATH; rejects :memory:).
 * - If RELEASE_DISPATCHER_ENABLED=true, fails closed BEFORE binding or reporting ready
 *   unless RELEASE_TRUSTED_RUNNER=true, pinned RELEASE_TRUSTED_CODE_ROOT,
 *   RELEASE_TRUSTED_COMMIT_SHA, RELEASE_TRUSTED_MANIFEST_SHA256, AND complete separated
 *   trusted runtime provider/broker configuration (GitHub App + read token, Cloudflare
 *   deploy token + separate policy verifier token, Lab audit token) all pass validation.
 * - Zero npm dependencies; OS Node 24 built-in http + node:crypto + node:sqlite only.
 */
import fs from 'node:fs'
import path from 'node:path'
import { createPrivateKey } from 'node:crypto'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isDurableSqlitePath } from './release-dispatcher.mjs'
import {
  ScopedCredentialBroker,
  GitHubReaderTokenProvider,
  assertDistinctRsaKeyPairs,
  validatePinnedCloudflareWorkerSchema,
  ALLOWED_RELEASE_REPO,
  ALLOWED_RELEASE_OWNER,
  ALLOWED_WORKER_NAME,
  ALLOWED_CF_PERMISSION_GROUPS,
  DEFAULT_READER_REFRESH_LEAD_MS,
  redactSecrets,
} from './release-credentials.mjs'
import {
  GitHubReleaseAdapter,
  CloudflareReleaseAdapter,
  LiveBillingGuardAdapter,
  LiveSmokeRunnerAdapter,
  LabAuditAdapter,
} from './release-adapters.mjs'
import {
  createReleaseRunnerServer,
  assertTrustedRunnerEnvironment,
  computeTrustedCodeManifest,
} from './release-runner.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')

function cliError(message, code, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra })
}

function readSecretSetting(env, valueKey, fileKey) {
  const direct = String(env[valueKey] || '').trim()
  if (direct) return direct
  const filePath = String(env[fileKey] || '').trim()
  if (!filePath) return ''
  if (!fs.existsSync(filePath)) {
    throw cliError(`${fileKey} points to missing file`, 'INVALID_PROVIDER_CONFIG')
  }
  return fs.readFileSync(filePath, 'utf8').trim()
}

function validateServiceUrl(rawUrl, defaultUrl, keyName) {
  const candidate = String(rawUrl || defaultUrl).trim()
  let parsed
  try {
    parsed = new URL(candidate)
  } catch {
    throw cliError(`Invalid URL in ${keyName}`, 'INVALID_PROVIDER_CONFIG')
  }
  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost'
  if (!(parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopback))) {
    throw cliError(
      `${keyName} must use https:// (or loopback http://127.0.0.1 / http://localhost for isolated tests)`,
      'UNSAFE_URL'
    )
  }
  return parsed.toString().replace(/\/+$/, '')
}

export function parseRunnerCliConfig(env = process.env) {
  const bindHost = String(env.RELEASE_RUNNER_HOST || '127.0.0.1').trim()
  const rawPort = env.RELEASE_RUNNER_PORT === undefined || env.RELEASE_RUNNER_PORT === ''
    ? '8788'
    : String(env.RELEASE_RUNNER_PORT).trim()
  const port = Number(rawPort)
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw cliError(`Invalid RELEASE_RUNNER_PORT: ${rawPort}`, 'INVALID_PORT')
  }

  const isLoopback = bindHost === '127.0.0.1' || bindHost === '::1' || bindHost === 'localhost'
  if (!isLoopback && env.RELEASE_PRIVATE_TLS_TERMINATED !== 'true') {
    throw cliError(
      `Refusing non-loopback bind (${bindHost}) without explicit RELEASE_PRIVATE_TLS_TERMINATED=true`,
      'UNSAFE_BIND_HOST'
    )
  }

  const dbPath = String(env.RELEASE_STATE_DB_PATH || '').trim()
  if (!isDurableSqlitePath(dbPath)) {
    throw cliError(
      'RELEASE_STATE_DB_PATH must point to a durable SQLite file (ephemeral/:memory: paths prohibited)',
      'DURABLE_STATE_REQUIRED'
    )
  }

  const codeRoot = String(env.RELEASE_TRUSTED_CODE_ROOT || DEFAULT_CODE_ROOT).trim()
  const enabled = env.RELEASE_DISPATCHER_ENABLED === 'true'
  return { bindHost, port, dbPath, codeRoot, enabled }
}

function readProtectedKeyFile(env, fileKey, forbiddenInlineKey) {
  const inlineVal = String(env[forbiddenInlineKey] || '').trim()
  if (inlineVal) {
    throw cliError(
      `Inline PEM env var ${forbiddenInlineKey} is prohibited; supply a protected key file path via ${fileKey}`,
      'INVALID_PROVIDER_CONFIG'
    )
  }
  const filePath = String(env[fileKey] || '').trim()
  if (!filePath) return ''
  if (!fs.existsSync(filePath)) {
    throw cliError(`${fileKey} points to missing file`, 'INVALID_PROVIDER_CONFIG')
  }
  const stat = fs.statSync(filePath)
  if (!stat.isFile()) {
    throw cliError(`${fileKey} must point to a regular file`, 'INVALID_PROVIDER_CONFIG')
  }
  return fs.readFileSync(filePath, 'utf8').trim()
}

function assertValidRsaPem(rawPem, keyName) {
  const pem = rawPem.includes('\\n') && !rawPem.includes('\n')
    ? rawPem.replace(/\\n/g, '\n')
    : rawPem
  try {
    const parsedKey = createPrivateKey(pem)
    if (parsedKey.asymmetricKeyType !== 'rsa') {
      throw new Error('non-RSA private key')
    }
  } catch {
    throw cliError(
      `${keyName} must contain a valid RSA private key in PEM format`,
      'INVALID_PROVIDER_CONFIG'
    )
  }
  return pem
}

/**
 * Validates and extracts all required trusted runtime provider & credential
 * broker configuration for RELEASE_DISPATCHER_ENABLED=true. Fails closed
 * before server bind/readiness if any dependency is missing, malformed,
 * unsafe, uses static Reader tokens / inline PEM env vars, or violates
 * Runner-vs-Reader or Cloudflare token separation.
 */
export function parseEnabledProviderConfig(env = process.env) {
  if (String(env.RELEASE_GITHUB_READ_TOKEN || '').trim() || String(env.RELEASE_GITHUB_READ_TOKEN_FILE || '').trim()) {
    throw cliError(
      'Static startup-only RELEASE_GITHUB_READ_TOKEN(_FILE) is prohibited; configure dedicated Reader App via RELEASE_GITHUB_READER_APP_ID, RELEASE_GITHUB_READER_INSTALLATION_ID, and RELEASE_GITHUB_READER_PRIVATE_KEY_FILE',
      'INVALID_PROVIDER_CONFIG'
    )
  }

  const githubAppId = String(env.RELEASE_GITHUB_APP_ID || '').trim()
  const githubInstallationId = String(env.RELEASE_GITHUB_INSTALLATION_ID || '').trim()
  const rawRunnerPrivateKey = readProtectedKeyFile(
    env,
    'RELEASE_GITHUB_PRIVATE_KEY_FILE',
    'RELEASE_GITHUB_PRIVATE_KEY_PEM'
  )

  const githubReaderAppId = String(env.RELEASE_GITHUB_READER_APP_ID || '').trim()
  const githubReaderInstallationId = String(env.RELEASE_GITHUB_READER_INSTALLATION_ID || '').trim()
  const rawReaderPrivateKey = readProtectedKeyFile(
    env,
    'RELEASE_GITHUB_READER_PRIVATE_KEY_FILE',
    'RELEASE_GITHUB_READER_PRIVATE_KEY_PEM'
  )

  const cloudflareAccountId = String(env.RELEASE_CLOUDFLARE_ACCOUNT_ID || '').trim()
  const cloudflareTokenId = String(env.RELEASE_CLOUDFLARE_TOKEN_ID || '').trim()
  const cloudflareWorkerEditorPermissionGroupId = String(
    env.RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID || ''
  ).trim()
  const cloudflareWorkerResourceKey = String(
    env.RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY || ''
  ).trim()
  const cloudflareApiToken = readSecretSetting(env, 'RELEASE_CLOUDFLARE_API_TOKEN', 'RELEASE_CLOUDFLARE_API_TOKEN_FILE')
  const cloudflarePolicyVerifierToken = readSecretSetting(
    env,
    'RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN',
    'RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN_FILE'
  )
  const explicitCfRoToken = readSecretSetting(env, 'RELEASE_CLOUDFLARE_RO_TOKEN', 'RELEASE_CLOUDFLARE_RO_TOKEN_FILE')
  const cloudflareReadOnlyToken = explicitCfRoToken || cloudflarePolicyVerifierToken

  const labAuditToken = readSecretSetting(env, 'RELEASE_LAB_AUDIT_TOKEN', 'RELEASE_LAB_AUDIT_TOKEN_FILE')

  const missing = []
  if (!githubAppId) missing.push('RELEASE_GITHUB_APP_ID')
  if (!githubInstallationId) missing.push('RELEASE_GITHUB_INSTALLATION_ID')
  if (!rawRunnerPrivateKey) missing.push('RELEASE_GITHUB_PRIVATE_KEY_FILE')
  if (!githubReaderAppId) missing.push('RELEASE_GITHUB_READER_APP_ID')
  if (!githubReaderInstallationId) missing.push('RELEASE_GITHUB_READER_INSTALLATION_ID')
  if (!rawReaderPrivateKey) missing.push('RELEASE_GITHUB_READER_PRIVATE_KEY_FILE')
  if (!cloudflareAccountId) missing.push('RELEASE_CLOUDFLARE_ACCOUNT_ID')
  if (!cloudflareTokenId) missing.push('RELEASE_CLOUDFLARE_TOKEN_ID')
  if (!cloudflareWorkerEditorPermissionGroupId) missing.push('RELEASE_CLOUDFLARE_WORKER_EDITOR_PERMISSION_GROUP_ID')
  if (!cloudflareWorkerResourceKey) missing.push('RELEASE_CLOUDFLARE_WORKER_RESOURCE_KEY')
  if (!cloudflareApiToken) missing.push('RELEASE_CLOUDFLARE_API_TOKEN|RELEASE_CLOUDFLARE_API_TOKEN_FILE')
  if (!cloudflarePolicyVerifierToken) {
    missing.push('RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN|RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN_FILE')
  }
  if (!labAuditToken) missing.push('RELEASE_LAB_AUDIT_TOKEN|RELEASE_LAB_AUDIT_TOKEN_FILE')

  if (missing.length > 0) {
    throw cliError(
      `Refusing enabled runner startup; missing required trusted provider configuration: ${missing.join(', ')}`,
      'PROVIDER_CONFIG_MISSING',
      { missing }
    )
  }

  for (const [key, val] of [
    ['RELEASE_GITHUB_APP_ID', githubAppId],
    ['RELEASE_GITHUB_INSTALLATION_ID', githubInstallationId],
    ['RELEASE_GITHUB_READER_APP_ID', githubReaderAppId],
    ['RELEASE_GITHUB_READER_INSTALLATION_ID', githubReaderInstallationId],
  ]) {
    if (!/^[0-9]{1,20}$/.test(val)) {
      throw cliError(`${key} must be numeric`, 'INVALID_PROVIDER_CONFIG')
    }
  }

  if (githubAppId === githubReaderAppId) {
    throw cliError(
      'RELEASE_GITHUB_READER_APP_ID must be strictly separate from RELEASE_GITHUB_APP_ID',
      'SHARED_CREDENTIAL'
    )
  }
  if (githubInstallationId === githubReaderInstallationId) {
    throw cliError(
      'RELEASE_GITHUB_READER_INSTALLATION_ID must be strictly separate from RELEASE_GITHUB_INSTALLATION_ID',
      'SHARED_CREDENTIAL'
    )
  }

  if (cloudflareApiToken === cloudflarePolicyVerifierToken) {
    throw cliError(
      'RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN must be strictly separate from RELEASE_CLOUDFLARE_API_TOKEN',
      'SHARED_CREDENTIAL'
    )
  }
  if (cloudflareApiToken === cloudflareReadOnlyToken) {
    throw cliError(
      'RELEASE_CLOUDFLARE_RO_TOKEN must be strictly separate from RELEASE_CLOUDFLARE_API_TOKEN',
      'SHARED_CREDENTIAL'
    )
  }

  const githubPrivateKeyPem = assertValidRsaPem(rawRunnerPrivateKey, 'RELEASE_GITHUB_PRIVATE_KEY_FILE')
  const githubReaderPrivateKeyPem = assertValidRsaPem(rawReaderPrivateKey, 'RELEASE_GITHUB_READER_PRIVATE_KEY_FILE')
  assertDistinctRsaKeyPairs(
    githubPrivateKeyPem,
    githubReaderPrivateKeyPem,
    'RELEASE_GITHUB_READER_PRIVATE_KEY_FILE must be strictly separate from RELEASE_GITHUB_PRIVATE_KEY_FILE'
  )

  const rawLead = env.RELEASE_GITHUB_READER_REFRESH_LEAD_MS === undefined || env.RELEASE_GITHUB_READER_REFRESH_LEAD_MS === ''
    ? String(DEFAULT_READER_REFRESH_LEAD_MS)
    : String(env.RELEASE_GITHUB_READER_REFRESH_LEAD_MS).trim()
  const githubReaderRefreshLeadMs = Number(rawLead)
  if (!Number.isInteger(githubReaderRefreshLeadMs) || githubReaderRefreshLeadMs < 1000 || githubReaderRefreshLeadMs > 30 * 60 * 1000) {
    throw cliError(`Invalid RELEASE_GITHUB_READER_REFRESH_LEAD_MS: ${rawLead}`, 'INVALID_PROVIDER_CONFIG')
  }

  const githubApiBase = validateServiceUrl(env.RELEASE_GITHUB_API_BASE, 'https://api.github.com', 'RELEASE_GITHUB_API_BASE')
  const cloudflareApiBase = validateServiceUrl(
    env.RELEASE_CLOUDFLARE_API_BASE,
    'https://api.cloudflare.com/client/v4',
    'RELEASE_CLOUDFLARE_API_BASE'
  )
  const workerOrigin = validateServiceUrl(env.RELEASE_WORKER_ORIGIN, 'https://agents.rblvnt.com', 'RELEASE_WORKER_ORIGIN')
  const pagesOrigin = validateServiceUrl(env.RELEASE_PAGES_ORIGIN, 'https://rblvnt.com', 'RELEASE_PAGES_ORIGIN')
  const labBaseUrl = validateServiceUrl(env.RELEASE_LAB_BASE_URL, workerOrigin, 'RELEASE_LAB_BASE_URL')

  const rawTicket = env.RELEASE_LAB_PARENT_TICKET === undefined || env.RELEASE_LAB_PARENT_TICKET === ''
    ? '311'
    : String(env.RELEASE_LAB_PARENT_TICKET).trim()
  const labParentTicket = Number(rawTicket)
  if (!Number.isInteger(labParentTicket) || labParentTicket <= 0) {
    throw cliError(`Invalid RELEASE_LAB_PARENT_TICKET: ${rawTicket}`, 'INVALID_PROVIDER_CONFIG')
  }

  const pinnedCfSchema = validatePinnedCloudflareWorkerSchema({
    accountId: cloudflareAccountId,
    workerName: ALLOWED_WORKER_NAME,
    permissionGroupId: cloudflareWorkerEditorPermissionGroupId,
    workerResourceKey: cloudflareWorkerResourceKey,
    allowOpaqueTargetIdBeforeLiveLookup: true,
  })

  const credentialPolicy = Object.freeze({
    repo: ALLOWED_RELEASE_REPO,
    workerName: ALLOWED_WORKER_NAME,
    githubOwner: ALLOWED_RELEASE_OWNER,
    githubAppId,
    githubInstallationId,
    githubReaderAppId,
    githubReaderInstallationId,
    cloudflareAccountId,
    cloudflareTokenId,
    cloudflareWorkerEditorPermissionGroupId: pinnedCfSchema.permissionGroupId,
    cloudflareWorkerResourceKey: pinnedCfSchema.workerResourceKey,
    allowedCfPermissionGroups: [...ALLOWED_CF_PERMISSION_GROUPS],
  })

  return {
    githubAppId,
    githubInstallationId,
    githubPrivateKeyPem,
    githubReaderAppId,
    githubReaderInstallationId,
    githubReaderPrivateKeyPem,
    githubReaderRefreshLeadMs,
    githubApiBase,
    cloudflareAccountId,
    cloudflareTokenId,
    cloudflareWorkerEditorPermissionGroupId: pinnedCfSchema.permissionGroupId,
    cloudflareWorkerResourceKey: pinnedCfSchema.workerResourceKey,
    cloudflareApiToken,
    cloudflarePolicyVerifierToken,
    cloudflareReadOnlyToken,
    cloudflareApiBase,
    workerOrigin,
    pagesOrigin,
    labBaseUrl,
    labAuditToken,
    labParentTicket,
    credentialPolicy,
  }
}

function assertProviderWiring(providers) {
  const checks = [
    ['credentialBroker', ['mintGitHubMergeToken', 'mintGitHubReadToken', 'acquireCloudflareDeployToken', 'registerSecret', 'redact']],
    ['githubReaderProvider', ['getToken', 'invalidateToken', 'close', 'redact']],
    ['github', ['getPullRequest', 'getBranchHead', 'getBranchProtection', 'getReviews', 'getChecks', 'mergePullRequest']],
    ['cloudflare', ['deployWorker', 'rollbackWorker']],
    ['billingGuard', ['verify']],
    ['smokeRunner', ['run']],
    ['labAudit', ['record']],
  ]
  for (const [name, methods] of checks) {
    const obj = providers?.[name]
    if (!obj || typeof obj !== 'object') {
      throw cliError(`Enabled runner missing required provider dependency: ${name}`, 'PROVIDER_WIRING_INCOMPLETE')
    }
    for (const method of methods) {
      if (typeof obj[method] !== 'function') {
        throw cliError(
          `Enabled runner provider ${name} missing required method ${method}()`,
          'PROVIDER_WIRING_INCOMPLETE'
        )
      }
    }
  }
  return providers
}

/**
 * Instantiates and wires the real ScopedCredentialBroker and all five release
 * adapters from validated trusted runtime configuration.
 */
export function buildRuntimeProviders(providerCfg, { now = () => new Date().toISOString() } = {}) {
  const ghOrigin = new URL(providerCfg.githubApiBase).origin
  const cfOrigin = new URL(providerCfg.cloudflareApiBase).origin
  const workerOrigin = new URL(providerCfg.workerOrigin).origin
  const pagesOrigin = new URL(providerCfg.pagesOrigin).origin
  const labOrigin = new URL(providerCfg.labBaseUrl).origin

  const credentialBroker = new ScopedCredentialBroker({
    githubAppId: providerCfg.githubAppId,
    githubInstallationId: providerCfg.githubInstallationId,
    githubPrivateKeyPem: providerCfg.githubPrivateKeyPem,
    githubApiBase: providerCfg.githubApiBase,
    cloudflareApiToken: providerCfg.cloudflareApiToken,
    cloudflarePolicyVerifierToken: providerCfg.cloudflarePolicyVerifierToken,
    cloudflareAccountId: providerCfg.cloudflareAccountId,
    cloudflareApiBase: providerCfg.cloudflareApiBase,
    credentialPolicy: providerCfg.credentialPolicy,
    allowedOrigins: [ghOrigin, cfOrigin],
    now,
  })

  credentialBroker.registerSecret(providerCfg.githubReaderPrivateKeyPem)

  const githubReaderProvider = new GitHubReaderTokenProvider({
    appId: providerCfg.githubReaderAppId,
    installationId: providerCfg.githubReaderInstallationId,
    privateKeyPem: providerCfg.githubReaderPrivateKeyPem,
    apiBase: providerCfg.githubApiBase,
    allowedOrigins: [ghOrigin],
    refreshLeadMs: providerCfg.githubReaderRefreshLeadMs,
    now,
    onSecretIssued: tok => credentialBroker.registerSecret(tok),
    mergeAppId: providerCfg.githubAppId,
    mergeInstallationId: providerCfg.githubInstallationId,
    mergePrivateKeyPem: providerCfg.githubPrivateKeyPem,
  })

  const github = new GitHubReleaseAdapter({
    apiBase: providerCfg.githubApiBase,
    pagesSiteBase: providerCfg.pagesOrigin,
    readTokenProvider: githubReaderProvider,
    credentialBroker,
    allowedOrigins: [ghOrigin, pagesOrigin],
  })

  const cloudflare = new CloudflareReleaseAdapter({
    apiBase: providerCfg.cloudflareApiBase,
    workerOrigin: providerCfg.workerOrigin,
    credentialBroker,
    githubAdapter: github,
    allowedOrigins: [cfOrigin, workerOrigin],
    now,
  })

  const billingGuard = new LiveBillingGuardAdapter({
    githubAdapter: github,
    cloudflareApiBase: providerCfg.cloudflareApiBase,
    cloudflareReadOnlyToken: providerCfg.cloudflareReadOnlyToken,
    cloudflareAccountId: providerCfg.cloudflareAccountId,
    allowedOrigins: [cfOrigin],
  })

  const smokeRunner = new LiveSmokeRunnerAdapter({
    workerOrigin: providerCfg.workerOrigin,
    pagesOrigin: providerCfg.pagesOrigin,
    allowedOrigins: [workerOrigin, pagesOrigin],
  })

  const labAudit = new LabAuditAdapter({
    labBaseUrl: providerCfg.labBaseUrl,
    auditToken: providerCfg.labAuditToken,
    parentTicket: providerCfg.labParentTicket,
    credentialBroker,
    allowedOrigins: [labOrigin],
  })

  return assertProviderWiring({
    credentialBroker,
    githubReaderProvider,
    github,
    cloudflare,
    billingGuard,
    smokeRunner,
    labAudit,
  })
}

export async function startReleaseRunnerCli({
  env = process.env,
  argv = process.argv.slice(2),
  stdout = process.stdout,
  now = () => new Date().toISOString(),
} = {}) {
  if (argv.includes('--print-manifest')) {
    const codeRoot = String(env.RELEASE_TRUSTED_CODE_ROOT || DEFAULT_CODE_ROOT).trim()
    const manifest = computeTrustedCodeManifest(SCRIPTS_DIR, codeRoot)
    stdout.write(JSON.stringify({
      codeRoot: manifest.realRoot,
      scriptsDir: manifest.realScriptsDir,
      manifestSha256: manifest.manifestSha256,
      files: manifest.files,
    }) + '\n')
    return { exited: true, code: 0 }
  }

  const cfg = parseRunnerCliConfig(env)
  let providers = null

  if (cfg.enabled) {
    // Fail closed before binding if activation is requested without full trusted code pin
    // OR without complete separated runtime provider & credential broker dependencies.
    assertTrustedRunnerEnvironment({
      env,
      codeRoot: cfg.codeRoot,
      loadedScriptsDir: SCRIPTS_DIR,
      bindHost: cfg.bindHost,
    })
    const providerCfg = parseEnabledProviderConfig(env)
    providers = buildRuntimeProviders(providerCfg, { now })
  }

  fs.mkdirSync(path.dirname(path.resolve(cfg.dbPath)), { recursive: true })

  if (argv.includes('--check-config')) {
    stdout.write(JSON.stringify({
      ok: true,
      enabled: cfg.enabled,
      bindHost: cfg.bindHost,
      port: cfg.port,
      durableState: true,
      codeRoot: cfg.codeRoot,
      providersConfigured: Boolean(providers),
    }) + '\n')
    return { exited: true, code: 0 }
  }

  const runner = createReleaseRunnerServer({
    env,
    codeRoot: cfg.codeRoot,
    loadedScriptsDir: SCRIPTS_DIR,
    bindHost: cfg.bindHost,
    dbPath: cfg.dbPath,
    ...(providers || {}),
    now,
  })

  await new Promise((resolve, reject) => {
    runner.server.once('error', reject)
    runner.server.listen(cfg.port, cfg.bindHost, resolve)
  })

  const addr = runner.server.address()
  const actualPort = typeof addr === 'object' && addr ? addr.port : cfg.port
  stdout.write(JSON.stringify({
    event: 'release_runner_listening',
    host: cfg.bindHost,
    port: actualPort,
    enabled: cfg.enabled,
    durableState: Boolean(runner.stateStore?.isDurable && runner.identityStore?.isDurable),
    providersConfigured: Boolean(providers),
  }) + '\n')

  let serverClosed = false
  const shutdown = async () => {
    let closeServerErr = null
    if (!serverClosed) {
      serverClosed = true
      try {
        await runner.closeAll()
      } catch (err) {
        closeServerErr = err
      }
    }
    let readerCloseErr = null
    if (providers?.githubReaderProvider && typeof providers.githubReaderProvider.close === 'function') {
      try {
        await providers.githubReaderProvider.close()
      } catch (err) {
        readerCloseErr = err
      }
    }
    if (closeServerErr) throw closeServerErr
    if (readerCloseErr) throw readerCloseErr
  }

  return {
    runner,
    port: actualPort,
    host: cfg.bindHost,
    githubReaderProvider: providers?.githubReaderProvider || null,
    shutdown,
  }
}

function collectEnvSecrets(env = process.env) {
  return [
    env.RELEASE_GITHUB_PRIVATE_KEY_PEM,
    env.RELEASE_GITHUB_READER_PRIVATE_KEY_PEM,
    env.RELEASE_GITHUB_READ_TOKEN,
    env.RELEASE_CLOUDFLARE_API_TOKEN,
    env.RELEASE_CLOUDFLARE_POLICY_VERIFIER_TOKEN,
    env.RELEASE_CLOUDFLARE_RO_TOKEN,
    env.RELEASE_LAB_AUDIT_TOKEN,
  ].filter(v => typeof v === 'string' && v.trim().length >= 8)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startReleaseRunnerCli()
    .then(handle => {
      if (handle?.exited) process.exit(handle.code)
      const onSignal = () => {
        handle.shutdown()
          .then(() => process.exit(0))
          .catch(err => {
            const safeError = redactSecrets(err?.message || String(err), collectEnvSecrets(process.env))
            process.stderr.write(JSON.stringify({
              event: 'release_runner_shutdown_failed',
              errorCode: err?.code || 'SHUTDOWN_FAILED',
              error: safeError,
            }) + '\n')
            process.exit(1)
          })
      }
      process.once('SIGINT', onSignal)
      process.once('SIGTERM', onSignal)
    })
    .catch(err => {
      const safeError = redactSecrets(err?.message || String(err), collectEnvSecrets(process.env))
      process.stderr.write(JSON.stringify({
        event: 'release_runner_startup_failed',
        errorCode: err?.code || 'STARTUP_FAILED',
        error: safeError,
      }) + '\n')
      process.exit(1)
    })
}

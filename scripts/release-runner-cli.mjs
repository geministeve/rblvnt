#!/usr/bin/env node
/**
 * Minimal runnable Node 24 CLI entry point for the #311/#439 trusted release runner.
 *
 * - Disabled by default (RELEASE_DISPATCHER_ENABLED !== 'true'): listens strictly on
 *   loopback (127.0.0.1), exposes /healthz with durableState:true, and rejects all
 *   mutating endpoints with HTTP 503 DISPATCHER_DISABLED.
 * - Requires a durable SQLite file path (RELEASE_STATE_DB_PATH; rejects :memory:).
 * - If RELEASE_DISPATCHER_ENABLED=true, fails closed unless RELEASE_TRUSTED_RUNNER=true,
 *   pinned RELEASE_TRUSTED_CODE_ROOT, RELEASE_TRUSTED_COMMIT_SHA, and
 *   RELEASE_TRUSTED_MANIFEST_SHA256 all pass assertTrustedRunnerEnvironment().
 * - Zero npm dependencies; OS Node 24 built-in http + node:sqlite only.
 */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isDurableSqlitePath } from './release-dispatcher.mjs'
import {
  createReleaseRunnerServer,
  assertTrustedRunnerEnvironment,
  computeTrustedCodeManifest,
} from './release-runner.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const DEFAULT_CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')

export function parseRunnerCliConfig(env = process.env) {
  const bindHost = String(env.RELEASE_RUNNER_HOST || '127.0.0.1').trim()
  const rawPort = env.RELEASE_RUNNER_PORT === undefined || env.RELEASE_RUNNER_PORT === ''
    ? '8788'
    : String(env.RELEASE_RUNNER_PORT).trim()
  const port = Number(rawPort)
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw Object.assign(new Error(`Invalid RELEASE_RUNNER_PORT: ${rawPort}`), { code: 'INVALID_PORT' })
  }

  const isLoopback = bindHost === '127.0.0.1' || bindHost === '::1' || bindHost === 'localhost'
  if (!isLoopback && env.RELEASE_PRIVATE_TLS_TERMINATED !== 'true') {
    throw Object.assign(
      new Error(`Refusing non-loopback bind (${bindHost}) without explicit RELEASE_PRIVATE_TLS_TERMINATED=true`),
      { code: 'UNSAFE_BIND_HOST' }
    )
  }

  const dbPath = String(env.RELEASE_STATE_DB_PATH || '').trim()
  if (!isDurableSqlitePath(dbPath)) {
    throw Object.assign(
      new Error('RELEASE_STATE_DB_PATH must point to a durable SQLite file (ephemeral/:memory: paths prohibited)'),
      { code: 'DURABLE_STATE_REQUIRED' }
    )
  }

  const codeRoot = String(env.RELEASE_TRUSTED_CODE_ROOT || DEFAULT_CODE_ROOT).trim()
  const enabled = env.RELEASE_DISPATCHER_ENABLED === 'true'
  return { bindHost, port, dbPath, codeRoot, enabled }
}

export async function startReleaseRunnerCli({ env = process.env, argv = process.argv.slice(2), stdout = process.stdout } = {}) {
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

  if (cfg.enabled) {
    // Fail closed before binding if activation is requested without full trusted code pin
    assertTrustedRunnerEnvironment({
      env,
      codeRoot: cfg.codeRoot,
      loadedScriptsDir: SCRIPTS_DIR,
      bindHost: cfg.bindHost,
    })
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
    }) + '\n')
    return { exited: true, code: 0 }
  }

  const runner = createReleaseRunnerServer({
    env,
    codeRoot: cfg.codeRoot,
    loadedScriptsDir: SCRIPTS_DIR,
    bindHost: cfg.bindHost,
    dbPath: cfg.dbPath,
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
  }) + '\n')

  let shuttingDown = false
  const shutdown = async () => {
    if (shuttingDown) return
    shuttingDown = true
    await runner.closeAll()
  }

  return { runner, port: actualPort, host: cfg.bindHost, shutdown }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startReleaseRunnerCli()
    .then(handle => {
      if (handle?.exited) process.exit(handle.code)
      const onSignal = () => {
        handle.shutdown().finally(() => process.exit(0))
      }
      process.once('SIGINT', onSignal)
      process.once('SIGTERM', onSignal)
    })
    .catch(err => {
      process.stderr.write(JSON.stringify({
        event: 'release_runner_startup_failed',
        errorCode: err?.code || 'STARTUP_FAILED',
        error: err?.message || String(err),
      }) + '\n')
      process.exit(1)
    })
}

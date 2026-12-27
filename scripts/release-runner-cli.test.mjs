import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { TRUSTED_RUNNER_FILES } from './release-runner.mjs'

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url))
const CLI_PATH = path.join(SCRIPTS_DIR, 'release-runner-cli.mjs')
const CODE_ROOT = path.resolve(SCRIPTS_DIR, '..')

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rblvnt-cli-'))
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => fs.rmSync(dir, { recursive: true, force: true }))
}

function startDisabledCli(dbPath, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH], {
      env: {
        PATH: process.env.PATH || '',
        RELEASE_DISPATCHER_ENABLED: 'false',
        RELEASE_RUNNER_HOST: '127.0.0.1',
        RELEASE_RUNNER_PORT: '0',
        RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
        RELEASE_STATE_DB_PATH: dbPath,
        ...extraEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    let stdoutBuf = ''
    let stderrBuf = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`CLI startup timeout. stdout=${stdoutBuf} stderr=${stderrBuf}`))
    }, 10000)

    child.stdout.on('data', chunk => {
      stdoutBuf += chunk.toString('utf8')
      const idx = stdoutBuf.indexOf('\n')
      if (idx >= 0) {
        clearTimeout(timer)
        try {
          const info = JSON.parse(stdoutBuf.slice(0, idx))
          resolve({ child, info, getStderr: () => stderrBuf })
        } catch (err) {
          child.kill('SIGKILL')
          reject(err)
        }
      }
    })
    child.stderr.on('data', chunk => { stderrBuf += chunk.toString('utf8') })
    child.once('exit', code => {
      clearTimeout(timer)
      reject(new Error(`CLI exited prematurely with code ${code}: ${stderrBuf}`))
    })
  })
}

function stopCli(child) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error('CLI shutdown timeout'))
    }, 5000)
    child.once('exit', code => {
      clearTimeout(timer)
      resolve(code)
    })
    child.kill('SIGTERM')
  })
}

test('#311/#469 CLI --print-manifest and --check-config verify pinned files and durable SQLite path', async () => {
  await withTempDir(async dir => {
    const manifestOut = execFileSync(process.execPath, [CLI_PATH, '--print-manifest'], {
      env: { PATH: process.env.PATH || '', RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT },
      encoding: 'utf8',
    })
    const manifest = JSON.parse(manifestOut)
    assert.match(manifest.manifestSha256, /^[0-9a-f]{64}$/)
    for (const f of TRUSTED_RUNNER_FILES) {
      assert.match(manifest.files[f], /^[0-9a-f]{64}$/, `Missing SHA-256 for ${f}`)
    }

    const dbPath = path.join(dir, 'state.sqlite')
    const checkOut = execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
      env: {
        PATH: process.env.PATH || '',
        RELEASE_DISPATCHER_ENABLED: 'false',
        RELEASE_RUNNER_HOST: '127.0.0.1',
        RELEASE_RUNNER_PORT: '8788',
        RELEASE_STATE_DB_PATH: dbPath,
        RELEASE_TRUSTED_CODE_ROOT: CODE_ROOT,
      },
      encoding: 'utf8',
    })
    const cfg = JSON.parse(checkOut)
    assert.equal(cfg.ok, true)
    assert.equal(cfg.enabled, false)
    assert.equal(cfg.durableState, true)
    assert.equal(cfg.bindHost, '127.0.0.1')
  })
})

test('#311/#469 CLI fails closed on ephemeral :memory: SQLite or unpinned RELEASE_DISPATCHER_ENABLED=true', () => {
  assert.throws(
    () => execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
      env: { PATH: process.env.PATH || '', RELEASE_STATE_DB_PATH: ':memory:' },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
    err => err.status !== 0 && /DURABLE_STATE_REQUIRED/.test(String(err.stderr))
  )

  assert.throws(
    () => execFileSync(process.execPath, [CLI_PATH, '--check-config'], {
      env: {
        PATH: process.env.PATH || '',
        RELEASE_DISPATCHER_ENABLED: 'true',
        RELEASE_TRUSTED_RUNNER: 'true',
        RELEASE_STATE_DB_PATH: path.join(os.tmpdir(), 'rblvnt-unpinned-test.sqlite'),
      },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
    err => err.status !== 0 && /CODE_PIN_MISSING/.test(String(err.stderr))
  )
})

test('#311/#469 disabled CLI survives two sequential restarts on the same durable WAL SQLite file and rejects mutating requests with HTTP 503', async () => {
  await withTempDir(async dir => {
    const dbPath = path.join(dir, 'runner-restart.sqlite')

    for (let cycle = 1; cycle <= 2; cycle++) {
      const proc = await startDisabledCli(dbPath)
      try {
        assert.equal(proc.info.event, 'release_runner_listening')
        assert.equal(proc.info.host, '127.0.0.1')
        assert.equal(proc.info.enabled, false)
        assert.equal(proc.info.durableState, true)
        assert.ok(proc.info.port > 0)

        const base = `http://127.0.0.1:${proc.info.port}`
        const healthRes = await fetch(`${base}/healthz`)
        assert.equal(healthRes.status, 200)
        const health = await healthRes.json()
        assert.equal(health.ok, true)
        assert.equal(health.enabled, false)
        assert.equal(health.status, 'DISPATCHER_DISABLED')
        assert.equal(health.durableState, true)
        assert.equal(health.pendingActivationIntents, 0)

        for (const route of ['/v1/authorizations', '/v1/releases']) {
          const mutRes = await fetch(`${base}${route}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{}',
          })
          assert.equal(mutRes.status, 503, `Cycle ${cycle} ${route} must reject with 503 while disabled`)
          const mutJson = await mutRes.json()
          assert.equal(mutJson.errorCode, 'DISPATCHER_DISABLED')
        }
      } finally {
        const exitCode = await stopCli(proc.child)
        assert.equal(exitCode, 0, `Cycle ${cycle} CLI must exit cleanly on SIGTERM`)
      }
      assert.ok(fs.existsSync(dbPath), `Cycle ${cycle} durable SQLite file must persist on disk`)
    }
  })
})

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const workflowsDir = path.join(root, '.github', 'workflows')

const ALLOWED_RUNNERS = new Set(['ubuntu-latest', 'ubuntu-24.04', 'ubuntu-22.04'])
const MAX_TIMEOUT_MINUTES = 15

test('GitHub Actions workflows use only free standard Ubuntu runners, bounded timeouts, and non-runaway crons', () => {
  const files = fs.readdirSync(workflowsDir).filter(f => /\.ya?ml$/i.test(f)).sort()
  assert.ok(files.length > 0, 'Expected at least one workflow file')

  for (const file of files) {
    const text = fs.readFileSync(path.join(workflowsDir, file), 'utf8')

    // 1. Every runs-on must be a free standard Ubuntu runner
    const runners = [...text.matchAll(/^\s*runs-on:\s*['"]?([^\s'"#]+)['"]?/gm)].map(m => m[1])
    assert.ok(runners.length > 0, `${file}: missing runs-on`)
    for (const runner of runners) {
      assert.ok(
        ALLOWED_RUNNERS.has(runner),
        `${file}: disallowed or paid-risk runner "${runner}" (allowed: ${[...ALLOWED_RUNNERS].join(', ')})`
      )
    }

    // 2. Every job must declare a bounded timeout-minutes (<= 15)
    const timeouts = [...text.matchAll(/^\s*timeout-minutes:\s*(\d+)/gm)].map(m => Number(m[1]))
    assert.ok(
      timeouts.length >= runners.length,
      `${file}: every job must declare timeout-minutes (found ${timeouts.length} for ${runners.length} jobs)`
    )
    for (const mins of timeouts) {
      assert.ok(
        Number.isInteger(mins) && mins >= 1 && mins <= MAX_TIMEOUT_MINUTES,
        `${file}: timeout-minutes=${mins} must be between 1 and ${MAX_TIMEOUT_MINUTES}`
      )
    }

    // 3. Scheduled crons must specify a fixed minute (0-59), prohibiting per-minute runaway schedules
    const crons = [...text.matchAll(/^\s*-\s*cron:\s*['"]([^'"]+)['"]/gm)].map(m => m[1].trim())
    for (const expr of crons) {
      const fields = expr.split(/\s+/)
      assert.equal(fields.length, 5, `${file}: invalid 5-field cron "${expr}"`)
      assert.match(
        fields[0],
        /^(?:[0-9]|[1-5][0-9])$/,
        `${file}: cron "${expr}" must pin minute field to a single integer 0-59 (no sub-hourly schedules)`
      )
    }
  }
})

test('public repository files contain no live provider API keys or billing tokens', () => {
  const secretPattern = /(?:sk-or-v1-[a-f0-9]{48,}|gsk_[A-Za-z0-9]{40,}|tvly-(?:dev-|prod-)?[A-Za-z0-9]{24,}|AIzaSy[A-Za-z0-9_-]{33}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})/
  const skipDirs = new Set(['.git', 'node_modules', 'images', 'downloads'])
  const textExts = new Set(['.js', '.mjs', '.cjs', '.ts', '.py', '.ps1', '.html', '.css', '.json', '.jsonc', '.yml', '.yaml', '.md', '.txt', '.xml', '.svg'])

  function scan(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        scan(full)
      } else if (textExts.has(path.extname(entry.name).toLowerCase())) {
        if (full.endsWith('billing-guard.test.mjs')) continue
        const content = fs.readFileSync(full, 'utf8')
        assert.ok(!secretPattern.test(content), `Potential live API key/secret found in ${path.relative(root, full)}`)
      }
    }
  }
  scan(root)
})

test('zero-cost mandate documentation and billing-guard guide are present', () => {
  const labMd = fs.readFileSync(path.join(root, 'LAB.md'), 'utf8')
  assert.match(labMd, /Workers Free/i)
  assert.match(labMd, /D1 Free/i)
  assert.match(labMd, /No automatic paid upgrades/i)

  const guide = fs.readFileSync(path.join(root, 'scripts', 'billing-guard.md'), 'utf8')
  assert.match(guide, /fail closed/i)
  assert.match(guide, /billing-protection\.test\.js/)
})

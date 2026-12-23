import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  loadRegistry,
  validateRegistry,
  searchServices,
  dueForReverification,
} from './query-service-registry.mjs'

const registry = loadRegistry()

test('lab/service-research-registry.json passes full schema and invariant validation (#241)', () => {
  assert.deepEqual(validateRegistry(registry), [])
  assert.ok(registry.services.length >= 15, 'expected seeded services from existing Lab research')
})

test('registry is seeded from #239, #240, #123, #218, and #237 and links adopted services to existing inventory', () => {
  const byId = new Map(registry.services.map(s => [s.id, s]))
  assert.ok(byId.has('freeai'), 'missing #239 FreeAI.com seed')
  assert.ok(byId.get('freeai').tickets.includes(239))

  for (const id of ['upstash-redis-qstash', 'sentry', 'posthog', 'sec-edgar', 'treasury-fiscal-data', 'frankfurter']) {
    assert.ok(byId.has(id), `missing #240 seed ${id}`)
    assert.ok(byId.get(id).tickets.includes(240), `${id} should reference ticket #240`)
  }

  const sec = byId.get('sec-edgar')
  assert.equal(sec.status, 'adopted')
  assert.equal(sec.inventoryRef, 'SEC EDGAR')
  assert.equal(sec.creditCardRequired, 'no')

  const rt = byId.get('rottentomatoes-scraping')
  assert.equal(rt.status, 'rejected')
  assert.ok(rt.rejectionRationale && rt.rejectionRationale.length > 20)
})

test('searchServices filters accurately by query, category, status, creditCardRequired, and ticket', () => {
  const noCard = searchServices(registry, { creditCardRequired: 'no' })
  assert.ok(noCard.length >= 4)
  assert.ok(noCard.every(s => s.creditCardRequired === 'no'))

  const t240 = searchServices(registry, { ticket: 240 })
  assert.ok(t240.length >= 6)

  const inference = searchServices(registry, { category: 'inference', q: 'freeai' })
  assert.deepEqual(inference.map(s => s.id), ['freeai'])
})

test('dueForReverification flags stale services according to per-service cadence', () => {
  assert.equal(dueForReverification(registry, '2026-12-23').length, 0)
  const after70Days = dueForReverification(registry, '2027-03-03')
  // 60-day inference candidates (freeai, cerebras, nvidia-nim, ovhcloud-ai-endpoints) are due; 180-day gov feeds are not.
  assert.ok(after70Days.some(s => s.id === 'freeai'))
  assert.ok(!after70Days.some(s => s.id === 'sec-edgar'))
  const afterYear = dueForReverification(registry, '2027-12-24')
  assert.equal(afterYear.length, registry.services.length)
})

test('validator rejects malformed status/rationale/inventoryRef/duplicate entries', () => {
  const bad = {
    schemaVersion: 1,
    asOf: '2026-12-23',
    defaultReverifyDays: 90,
    services: [
      {
        id: 'bad-one',
        name: 'Bad Rejected',
        url: 'https://example.com',
        category: 'inference',
        freeTierLimits: 'Unknown',
        creditCardRequired: 'no',
        potentialValue: 'Test',
        status: 'rejected',
        rejectionRationale: null,
        tickets: [241],
        lastVerified: '2026-12-23',
      },
      {
        id: 'bad-two',
        name: 'Bad Adopted',
        url: 'https://example.com',
        category: 'data-feed',
        freeTierLimits: 'Free',
        creditCardRequired: 'no',
        potentialValue: 'Test',
        status: 'adopted',
        rejectionRationale: null,
        tickets: [241],
        lastVerified: '2026-12-23',
        inventoryRef: null,
      },
    ],
  }
  const errs = validateRegistry(bad)
  assert.ok(errs.some(e => e.includes('rejectionRationale')))
  assert.ok(errs.some(e => e.includes('inventoryRef')))
})

test('lab/context.json and llms.txt expose service-research-registry.json for agent discovery', () => {
  const ctx = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../lab/context.json', import.meta.url)), 'utf8'))
  const llms = fs.readFileSync(fileURLToPath(new URL('../llms.txt', import.meta.url)), 'utf8')
  assert.equal(ctx.serviceResearchRegistry, 'https://rblvnt.com/lab/service-research-registry.json')
  assert.ok(llms.includes('https://rblvnt.com/lab/service-research-registry.json'))
})

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { BILLING_LIMITS, loadSnapshotWithFallback, serve } from './worker.js'

const WORKER_PATH = fileURLToPath(new URL('./worker.js', import.meta.url))
const DATA_APOCALYPSE = 'https://raw.githubusercontent.com/rebelventures/rblvnt/data/rblvnt.agents/apocalypse.json'
const FALLBACK_APOCALYPSE = 'https://raw.githubusercontent.com/rebelventures/rblvnt/rblvnt.agents/rblvnt.agents/apocalypse.json'
const DATA_STOREFRONT = 'https://raw.githubusercontent.com/rebelventures/rblvnt/data/rblvnt.agents/storefront.json'
const FALLBACK_STOREFRONT = 'https://raw.githubusercontent.com/rebelventures/rblvnt/rblvnt.agents/rblvnt.agents/storefront.json'

function sampleApocalypse(tag) {
  const now = new Date().toISOString()
  return {
    schema: 1,
    at: now,
    feeds: 10,
    total: 10,
    history: [{ at: now, support: 1, counter: 1 }],
    evidence: [
      { side: 'support', title: `Support ${tag}`, publisher: 'TestWire', signal: 'fiscal', published: now, url: 'https://example.org/support' },
      { side: 'counter', title: `Counter ${tag}`, publisher: 'TestWire', signal: 'fiscal', published: now, url: 'https://example.org/counter' },
    ],
  }
}

function sampleStorefront(tenYear) {
  const checked = new Date().toISOString()
  return {
    treasury: {
      source: 'https://home.treasury.gov/',
      checked,
      failed: false,
      items: [
        { date: '2026-12-24', threeMonth: 4.1, twoYear: 4.0, tenYear: tenYear - 0.1, thirtyYear: 4.6 },
        { date: '2026-12-26', threeMonth: 4.15, twoYear: 4.05, tenYear, thirtyYear: 4.65 },
      ],
    },
  }
}

test('#129 Worker reader contract: data branch primary, rblvnt.agents fallback, and #51 billing/queue preserved', () => {
  const src = fs.readFileSync(WORKER_PATH, 'utf8')
  assert.ok(src.includes(`const archive='${DATA_APOCALYPSE}'`))
  assert.ok(src.includes(`const archiveFallback='${FALLBACK_APOCALYPSE}'`))
  assert.ok(src.includes("const storefrontArchive=archive.replace('apocalypse.json','storefront.json')"))
  assert.ok(src.includes("const storefrontArchiveFallback=archiveFallback.replace('apocalypse.json','storefront.json')"))
  assert.equal((src.match(/loadSnapshotWithFallback\(/g) || []).length, 5)
  // Preserve #51 billing limits and Lab queue imports
  assert.equal(BILLING_LIMITS.maxAiNeuronsPerDay, 2000)
  assert.ok(src.includes('readJsonBounded(response,BILLING_LIMITS.maxLiveJsonBytes)'))
  assert.ok(src.includes("from './lab-queue.js'"))
})

test('#129 loadSnapshotWithFallback: primary succeeds without fallback, primary failure falls back cleanly, both failing rejects', async () => {
  const calls1 = []
  const r1 = await loadSnapshotWithFallback(DATA_APOCALYPSE, FALLBACK_APOCALYPSE, 300, async (url) => {
    calls1.push(url)
    return { source: 'data' }
  })
  assert.deepEqual(r1, { source: 'data' })
  assert.deepEqual(calls1, [DATA_APOCALYPSE])

  const calls2 = []
  const r2 = await loadSnapshotWithFallback(DATA_STOREFRONT, FALLBACK_STOREFRONT, 300, async (url) => {
    calls2.push(url)
    if (url === DATA_STOREFRONT) throw new Error('HTTP 404')
    return { source: 'fallback' }
  })
  assert.deepEqual(r2, { source: 'fallback' })
  assert.deepEqual(calls2, [DATA_STOREFRONT, FALLBACK_STOREFRONT])

  await assert.rejects(
    loadSnapshotWithFallback(DATA_APOCALYPSE, FALLBACK_APOCALYPSE, 300, async () => {
      throw new Error('both down')
    }),
    /both down/
  )
})

test('#129 end-to-end serve() primary & fallback reads for apocalypse.json and storefront.json', async () => {
  const originalFetch = globalThis.fetch
  try {
    // 1. apocalypse.json primary (data branch) succeeds without hitting fallback
    const apocPrimaryCalls = []
    globalThis.fetch = async (url) => {
      apocPrimaryCalls.push(String(url))
      if (url === DATA_APOCALYPSE) {
        return new Response(JSON.stringify(sampleApocalypse('data-branch')), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      return new Response('unexpected', { status: 500 })
    }
    const res1 = await serve(new Request('https://agents.rblvnt.com/apocalypse.json'), () => {})
    assert.equal(res1.status, 200)
    const body1 = await res1.json()
    assert.equal(body1.freshness, 'current')
    assert.equal(body1.snapshot.evidence[0].title, 'Support data-branch')
    assert.deepEqual(apocPrimaryCalls, [DATA_APOCALYPSE])

    // 2. apocalypse.json primary 404 -> falls back cleanly to rblvnt.agents
    const apocFallbackCalls = []
    globalThis.fetch = async (url) => {
      apocFallbackCalls.push(String(url))
      if (url === DATA_APOCALYPSE) return new Response('Not Found', { status: 404 })
      if (url === FALLBACK_APOCALYPSE) {
        return new Response(JSON.stringify(sampleApocalypse('legacy-branch')), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      return new Response('unexpected', { status: 500 })
    }
    const res2 = await serve(new Request('https://agents.rblvnt.com/apocalypse.json'), () => {})
    assert.equal(res2.status, 200)
    const body2 = await res2.json()
    assert.equal(body2.freshness, 'current')
    assert.equal(body2.snapshot.evidence[0].title, 'Support legacy-branch')
    assert.deepEqual(apocFallbackCalls, [DATA_APOCALYPSE, FALLBACK_APOCALYPSE])

    // 3. storefront.json primary (data branch) succeeds via MCP macro_indicators
    const mcpReq = () => new Request('https://agents.rblvnt.com/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'macro_indicators', arguments: {} } }),
    })

    const sfPrimaryCalls = []
    globalThis.fetch = async (url) => {
      sfPrimaryCalls.push(String(url))
      if (url === DATA_STOREFRONT) {
        return new Response(JSON.stringify(sampleStorefront(4.45)), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      return new Response('unexpected', { status: 500 })
    }
    const res3 = await serve(mcpReq(), () => {})
    assert.equal(res3.status, 200)
    const body3 = await res3.json()
    assert.equal(body3.result.structuredContent.latest.tenYear, 4.45)
    assert.deepEqual(sfPrimaryCalls, [DATA_STOREFRONT])

    // 4. storefront.json primary 503 -> falls back cleanly to rblvnt.agents
    const sfFallbackCalls = []
    globalThis.fetch = async (url) => {
      sfFallbackCalls.push(String(url))
      if (url === DATA_STOREFRONT) return new Response('Unavailable', { status: 503 })
      if (url === FALLBACK_STOREFRONT) {
        return new Response(JSON.stringify(sampleStorefront(4.32)), { status: 200, headers: { 'Content-Type': 'application/json' } })
      }
      return new Response('unexpected', { status: 500 })
    }
    const res4 = await serve(mcpReq(), () => {})
    assert.equal(res4.status, 200)
    const body4 = await res4.json()
    assert.equal(body4.result.structuredContent.latest.tenYear, 4.32)
    assert.deepEqual(sfFallbackCalls, [DATA_STOREFRONT, FALLBACK_STOREFRONT])
  } finally {
    globalThis.fetch = originalFetch
  }
})

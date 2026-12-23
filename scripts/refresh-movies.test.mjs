import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  PROVIDERS,
  isBoiseMidnightWindow,
  validateMovie,
  validateProviderList,
  fetchJsonWithRetry,
  normalizeTmdbMovie,
  normalizeWatchmodeMovie,
  mergeCatalog,
} from './refresh-movies.mjs'

const catalog = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../movies/catalog.json', import.meta.url)), 'utf8'))
const html = fs.readFileSync(fileURLToPath(new URL('../movies/index.html', import.meta.url)), 'utf8')

test('movies/catalog.json contains valid seeded movies across all 5 supported providers (#217)', () => {
  assert.equal(catalog.schema, 1)
  assert.equal(catalog.timezone, 'America/Boise')
  assert.deepEqual(catalog.services, PROVIDERS.map(p => p.name))
  assert.equal(catalog.movies.length, 30)
  for (const m of catalog.movies) {
    assert.equal(validateMovie(m), true, `invalid seeded movie ${m.id}`)
  }
  for (const p of PROVIDERS) {
    const count = catalog.movies.filter(m => m.service === p.service).length
    assert.ok(count >= 6, `expected >=6 movies for ${p.name}, got ${count}`)
  }
})

test('isBoiseMidnightWindow handles MST (winter UTC-7) and MDT (summer UTC-6) DST transitions accurately', () => {
  // Winter MST (UTC-7): midnight America/Boise is 07:00 UTC
  assert.equal(isBoiseMidnightWindow(Date.parse('2026-12-23T07:05:00Z')), true)
  assert.equal(isBoiseMidnightWindow(Date.parse('2026-12-23T06:05:00Z')), false) // 23:05 MST
  assert.equal(isBoiseMidnightWindow(Date.parse('2026-12-23T08:05:00Z')), false) // 01:05 MST

  // Summer MDT (UTC-6): midnight America/Boise is 06:00 UTC
  assert.equal(isBoiseMidnightWindow(Date.parse('2026-07-15T06:05:00Z')), true)
  assert.equal(isBoiseMidnightWindow(Date.parse('2026-07-15T07:05:00Z')), false) // 01:05 MDT
  assert.equal(isBoiseMidnightWindow(Date.parse('2026-07-15T05:05:00Z')), false) // 23:05 MDT
})

test('TMDB and Watchmode normalizers enforce data quality and reject unsafe URLs', () => {
  const tmdb = normalizeTmdbMovie({
    id: 693134,
    title: 'Dune: Part Two',
    release_date: '2024-02-27',
    runtime: 166,
    vote_average: 8.3,
    genres: [{ name: 'Sci-Fi' }, { name: 'Adventure' }],
    overview: 'Paul joins the Fremen.',
    poster_path: '/poster.jpg',
    release_dates: { results: [{ iso_3166_1: 'US', release_dates: [{ certification: 'PG-13' }] }] },
  }, 0)
  assert.ok(tmdb)
  assert.equal(tmdb.rating, 'PG-13')
  assert.equal(tmdb.audience, 83)
  assert.equal(tmdb.watchUrl, 'https://www.themoviedb.org/movie/693134/watch?locale=US')

  const wm = normalizeWatchmodeMovie({
    id: 12345,
    title: 'Wolfwalkers',
    year: 2020,
    runtime_minutes: 103,
    critic_score: 99,
    user_rating: 8.7,
    us_rating: 'PG',
    genre_names: ['Animation', 'Fantasy'],
    plot_overview: 'A young hunter travels to Ireland.',
    poster: 'https://cdn.watchmode.com/posters/12345.jpg',
  }, 4)
  assert.ok(wm)
  assert.equal(wm.critics, 99)
  assert.equal(wm.audience, 87)

  // Reject insecure http:// poster URLs and out-of-range scores
  assert.equal(validateMovie({ ...tmdb, poster: 'http://insecure.example/a.jpg' }), false)
  assert.equal(validateMovie({ ...tmdb, audience: 150 }), false)
  assert.equal(validateProviderList([tmdb, tmdb], 3).length, 0)
})

test('fetchJsonWithRetry retries transient 5xx/429 and enforces free-tier call budget cap', async () => {
  let calls = 0
  const budget = { remaining: 5 }
  const data = await fetchJsonWithRetry('https://api.example/test', {}, {
    maxRetries: 2,
    budget,
    sleep: async () => {},
    fetchImpl: async () => {
      calls++
      if (calls < 2) return { ok: false, status: 503 }
      return { ok: true, json: async () => ({ ok: true }) }
    },
  })
  assert.deepEqual(data, { ok: true })
  assert.equal(calls, 2)
  assert.equal(budget.remaining, 3)

  await assert.rejects(
    fetchJsonWithRetry('https://api.example/test', {}, { budget: { remaining: 0 }, fetchImpl: async () => ({ ok: true }) }),
    /budget exhausted/i
  )
})

test('mergeCatalog preserves per-provider previous data on partial failure and throws on total failure', () => {
  const mk = (svc, n) => Array.from({ length: n }, (_, i) => ({
    id: `tmdb_${svc}_${i}`,
    title: `Movie ${svc}-${i}`,
    rating: 'PG-13',
    year: 2025,
    min: 110,
    genres: ['Drama'],
    critics: null,
    audience: 85,
    service: svc,
    desc: 'Synthetic test film.',
    poster: 'https://image.tmdb.org/t/p/w154/x.jpg',
    watchUrl: 'https://www.themoviedb.org/movie/1/watch?locale=US',
  }))

  // Partial update: providers 0..3 succeed, provider 4 (Apple TV) fails -> retains Apple TV's 6 existing movies!
  const partial = mergeCatalog({
    existing: catalog,
    updates: { 0: mk(0, 4), 1: mk(1, 4), 2: mk(2, 4), 3: mk(3, 4) },
    providerErrors: { 4: 'HTTP 503' },
    source: 'tmdb',
    now: Date.parse('2026-12-24T07:05:00Z'),
  })
  assert.equal(partial.status, 'partial')
  assert.equal(partial.providerStatus['0'].ok, true)
  assert.equal(partial.providerStatus['4'].ok, false)
  assert.equal(partial.providerStatus['4'].retainedFrom, catalog.refreshedAt)
  assert.equal(partial.movies.filter(m => m.service === 4).length, 6)

  // Total failure: 0 providers succeed -> throws so last successful catalog.json is untouched.
  assert.throws(
    () => mergeCatalog({ existing: catalog, updates: {}, providerErrors: { 0: 'down' }, source: 'tmdb' }),
    /preserving last successful catalog/i
  )
})

test('movies/index.html loads catalog.json dynamically and renders actual refresh timestamp & attribution', () => {
  assert.ok(html.includes('./catalog.json'))
  assert.ok(html.includes('id="freshness"'))
  assert.ok(html.includes('id="attribution"'))
  assert.ok(!html.includes('Curated picks checked Dec 19, 2026'))
  assert.ok(html.includes('<link rel="canonical" href="https://rblvnt.com/movies/">'))
})

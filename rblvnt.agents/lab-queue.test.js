import test from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { createHash } from 'node:crypto'
import worker from './worker.js'

const key = crypto.randomUUID() + crypto.randomUUID()
const sqlite = new DatabaseSync(':memory:')
const wrap = (sql, args = []) => ({
  bind: (...v) => wrap(sql, v),
  run: () => {
    const total = () => sqlite.prepare('SELECT total_changes() n').get().n
    const before = total()
    const r = sqlite.prepare(sql).run(...args)
    return { meta: { changes: total() - before, last_row_id: r.lastInsertRowid } }
  },
  all: () => ({ results: sqlite.prepare(sql).all(...args) }),
  first: () => sqlite.prepare(sql).get(...args),
})
const env = {
  LAB_OWNER_SHA: createHash('sha256').update(key).digest('hex'),
  OBS: { prepare: wrap, batch: list => list.map(q => q.run()) },
}

async function api(op, args = {}, token = key, path = '/lab', origin = 'https://rblvnt.com') {
  const r = await worker.fetch(new Request('https://agents.rblvnt.com' + path, {
    method: 'POST',
    headers: { origin, Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(path === '/lab' ? { op, args } : { jsonrpc: '2.0', id: 1, method: op, params: args }),
  }), env, {})
  return { code: r.status, ...await r.json() }
}

test('Lab queue counts are returned in me, counts, brief, and search total (#222)', async () => {
  const me = await api('me')
  assert.equal(me.code, 200)
  assert.equal(me.counts.open, 0)
  assert.equal(me.counts.claimed, 0)
  assert.ok(me.counts.integrations >= 35)
  assert.deepEqual(me.counts.contributors, { active: 0, revoked: 0, hidden: 0 })

  const writer = (await api('issue', { name: 'queue-writer', role: 'writer' })).key
  const t1 = (await api('add', { kind: 'idea', title: 'Queue item 1', note: 'Open item 1', state: 'open' }, writer)).id
  const t2 = (await api('add', { kind: 'idea', title: 'Queue item 2', note: 'Open item 2', state: 'open' }, writer)).id
  const t3 = (await api('add', { kind: 'idea', title: 'Queue item 3', note: 'Open item 3', state: 'open' }, writer)).id
  await api('status', { parent: t2, state: 'claimed', note: 'Working on it' }, writer)
  await api('status', { parent: t3, state: 'closed', note: 'Completed' }, writer)
  await api('send', { to: 'queue-writer', body: 'Heads up', ticket: t1, requestId: 'q-msg-1' })

  const ownerCounts = await api('counts')
  assert.equal(ownerCounts.open, 1)
  assert.equal(ownerCounts.claimed, 1)
  assert.equal(ownerCounts.activeQueue, 2)
  assert.equal(ownerCounts.closed, 1)
  assert.equal(ownerCounts.contributors.active, 1)

  const writerCounts = await api('counts', {}, writer)
  assert.equal(writerCounts.open, 1)
  assert.equal(writerCounts.unread, 1)
  assert.equal(writerCounts.contributors, undefined, 'contributor card counts are owner-only')

  const brief = await api('brief', {}, writer)
  assert.equal(brief.counts.open, 1)
  assert.equal(brief.counts.claimed, 1)
  assert.equal(brief.counts.unread, 1)

  const searchPage = await api('search', { kind: 'integration', limit: 5 }, writer)
  assert.equal(searchPage.items.length, 5)
  assert.ok(searchPage.total >= 35, 'search must report exact total across pages')
})

test('Owner can remove revoked contributors from queue while keeping IDs permanently reserved (#223)', async () => {
  const writer = (await api('issue', { name: 'rev-writer', role: 'writer' })).key
  await api('issue', { name: 'rev-old-1', role: 'reader' })
  await api('issue', { name: 'rev-old-2', role: 'commenter' })

  // Non-owner cannot hide or restore revoked cards.
  assert.equal((await api('hide_revoked', { name: 'rev-old-1' }, writer)).code, 403)
  assert.equal((await api('restore_revoked', { name: 'rev-old-1' }, writer)).code, 403)

  // Active contributor cannot be removed before revocation.
  assert.equal((await api('hide_revoked', { name: 'rev-old-1' })).code, 409)
  assert.equal((await api('hide_revoked', { name: 'does-not-exist' })).code, 404)

  // Revoke both, remove one individually, then remove remaining with all:true.
  await api('revoke', { name: 'rev-old-1' })
  await api('revoke', { name: 'rev-old-2' })
  const single = await api('hide_revoked', { name: 'rev-old-1' })
  assert.equal(single.code, 200)
  assert.equal(single.removed, 'rev-old-1')

  const visible1 = await api('cards')
  assert.ok(!Object.values(visible1).some(r => r?.name === 'rev-old-1'))
  assert.ok(Object.values(visible1).some(r => r?.name === 'rev-old-2'))

  // Permanent ID reservation still blocks re-issuing a removed revoked ID.
  assert.equal((await api('issue', { name: 'rev-old-1', role: 'reader' })).code, 409)

  // Remove all remaining revoked entries from queue.
  const bulk = await api('hide_revoked', { all: true })
  assert.equal(bulk.code, 200)
  assert.equal(bulk.removed, 1)

  const counts = await api('counts')
  assert.equal(counts.contributors.revoked, 0)
  assert.equal(counts.contributors.hidden, 2)

  // includeHidden lets owner audit & optionally restore to list (still revoked, never reactivated).
  const allCards = await api('cards', { includeHidden: true })
  const hiddenRow = Object.values(allCards).find(r => r?.name === 'rev-old-1')
  assert.ok(hiddenRow && hiddenRow.active === 0 && hiddenRow.hidden === 1)

  const restored = await api('restore_revoked', { name: 'rev-old-1' })
  assert.equal(restored.code, 200)
  assert.equal(restored.hidden, false)
  assert.equal((await api('issue', { name: 'rev-old-1', role: 'reader' })).code, 409)
})

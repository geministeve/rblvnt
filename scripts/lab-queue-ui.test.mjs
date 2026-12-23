import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const read = name => fs.readFileSync(fileURLToPath(new URL('../lab/' + name, import.meta.url)), 'utf8')
const html = read('index.html')
const js = read('lab.js')
const css = read('lab.css')

function makeNode(tag = 'div', textContent = '') {
  return {
    tag,
    textContent,
    className: '',
    hidden: false,
    disabled: false,
    dataset: {},
    children: [],
    elements: {},
    append(...items) { this.children.push(...items) },
    replaceChildren(...items) { this.children = [...items] },
    scrollIntoView() {},
    querySelector() { return makeNode('button') },
    addEventListener() {},
    setAttribute() {},
    reset() {},
  }
}

test('lab/index.html and lab/lab.css define queue count badges and revoked-contributor queue controls (#222, #223)', () => {
  for (const id of ['cnt-all', 'cnt-tasks', 'cnt-channel', 'cnt-closed', 'cnt-registry', 'cnt-glitch', 'cnt-people', 'queueSummary', 'rosterSummary', 'removeAllRevoked', 'toggleHiddenRevoked']) {
    assert.ok(html.includes(`id="${id}"`), `missing #${id} in lab/index.html`)
  }
  assert.match(css, /\.badge/)
  assert.match(css, /\.queue-strip/)
  assert.match(css, /\.revoked-row/)
})

test('lab/lab.js renders live queue counts and updates heading totals (#222)', async () => {
  const nodes = {
    entry: makeNode('form'),
    filters: makeNode('form'),
    editor: Object.assign(makeNode('dialog'), { open: false }),
    queueSummary: makeNode('div'),
    heading: makeNode('h2'),
    list: makeNode('div'),
    msg: makeNode('p'),
  }
  for (const name of ['title', 'note', 'why', 'tags', 'ref']) nodes.entry.elements[name] = makeNode('input')
  const win = {}
  win.self = win.top = win
  const ctx = {
    window: win,
    location: { protocol: 'https:', hash: '', pathname: '/lab/', search: '', replace() {} },
    history: { replaceState() {} },
    document: {
      getElementById: id => (nodes[id] ??= makeNode('div')),
      querySelectorAll: () => [],
      createElement: tag => makeNode(tag),
    },
    URLSearchParams,
    fetch: async (_, options) => {
      const { op } = JSON.parse(options.body)
      const data = op === 'search' ? { total: 21, before: null, items: [] } : {}
      return { ok: true, headers: { get: () => 'application/json' }, json: async () => data }
    },
  }
  vm.runInNewContext(js + '\nthis.__renderCounts = renderCounts; this.__load = load; this.__setHeading = h => { currentHeading = h }', ctx)

  ctx.__renderCounts({
    open: 21,
    claimed: 2,
    resolved: 3,
    closed: 18,
    entries: 247,
    integrations: 39,
    glitch: 6,
    unread: 4,
    contributors: { active: 5, revoked: 3, hidden: 1 },
  })
  assert.equal(nodes['cnt-tasks'].textContent, '21')
  assert.equal(nodes['cnt-channel'].textContent, '4')
  assert.equal(nodes['cnt-closed'].textContent, '18')
  assert.equal(nodes['cnt-people'].textContent, '5')
  assert.equal(nodes.queueSummary.children.length, 4)
  assert.equal(nodes.queueSummary.children[0].textContent, 'Open: 21')
  assert.equal(nodes.queueSummary.children[1].textContent, 'Claimed: 2')

  ctx.__setHeading('Open work')
  await ctx.__load()
  assert.equal(nodes.heading.textContent, 'Open work (21)')
})

test('lab/lab.js removes individual or all revoked contributors and toggles hidden view (#223)', async () => {
  const nodes = {
    entry: makeNode('form'),
    filters: makeNode('form'),
    editor: Object.assign(makeNode('dialog'), { open: false }),
    roster: makeNode('div'),
    rosterSummary: makeNode('small'),
    removeAllRevoked: makeNode('button'),
    toggleHiddenRevoked: makeNode('button'),
    msg: makeNode('p'),
  }
  for (const name of ['title', 'note', 'why', 'tags', 'ref']) nodes.entry.elements[name] = makeNode('input')
  const calls = []
  let confirmReply = true
  let cards = [
    { name: 'gemini-steve', role: 'writer', active: 1, hidden: 0 },
    { name: 'old-client-1', role: 'writer', active: 0, hidden: 0 },
    { name: 'old-client-2', role: 'reader', active: 0, hidden: 0 },
  ]
  const win = {}
  win.self = win.top = win
  const ctx = {
    window: win,
    location: { protocol: 'https:', hash: '', pathname: '/lab/', search: '', replace() {} },
    history: { replaceState() {} },
    document: {
      getElementById: id => (nodes[id] ??= makeNode('div')),
      querySelectorAll: () => [],
      createElement: tag => makeNode(tag),
    },
    URLSearchParams,
    confirm: () => confirmReply,
    fetch: async (_, options) => {
      const body = JSON.parse(options.body)
      calls.push(body)
      let data = {}
      if (body.op === 'cards') {
        data = body.args.includeHidden ? cards : cards.filter(c => c.active || !c.hidden)
      } else if (body.op === 'hide_revoked') {
        if (body.args.all) {
          let removed = 0
          for (const c of cards) if (!c.active && !c.hidden) { c.hidden = 1; removed++ }
          data = { hiddenAll: true, removed }
        } else {
          const t = cards.find(c => c.name === body.args.name)
          if (t) t.hidden = 1
          data = { removed: body.args.name, hidden: true }
        }
      } else if (body.op === 'restore_revoked') {
        const t = cards.find(c => c.name === body.args.name)
        if (t) t.hidden = 0
        data = { restored: body.args.name, hidden: false }
      } else if (body.op === 'counts') {
        data = {
          open: 1, claimed: 0, resolved: 0, closed: 0, entries: 1, integrations: 0, glitch: 0, unread: 0,
          contributors: {
            active: cards.filter(c => c.active).length,
            revoked: cards.filter(c => !c.active && !c.hidden).length,
            hidden: cards.filter(c => !c.active && c.hidden).length,
          },
        }
      }
      return { ok: true, headers: { get: () => 'application/json' }, json: async () => data }
    },
  }
  vm.runInNewContext(js + '\nthis.__roster = roster', ctx)

  await ctx.__roster()
  assert.equal(nodes.rosterSummary.textContent, '1 active · 2 revoked')
  assert.equal(nodes.removeAllRevoked.hidden, false)
  const oldRow = nodes.roster.children.find(r => r.textContent.includes('old-client-1'))
  const removeBtn = oldRow.children.find(b => b.textContent === 'Remove')
  assert.ok(removeBtn, 'revoked contributor must expose Remove button')

  // Single remove
  await removeBtn.onclick()
  assert.ok(calls.some(c => c.op === 'hide_revoked' && c.args.name === 'old-client-1'))
  assert.equal(nodes.roster.children.length, 2)

  // Remove all remaining revoked
  await nodes.removeAllRevoked.onclick()
  assert.ok(calls.some(c => c.op === 'hide_revoked' && c.args.all === true))
  assert.equal(nodes.roster.children.length, 1)
  assert.equal(nodes.removeAllRevoked.hidden, true)

  // Toggle Show removed -> displays hidden revoked rows with Restore to list
  await nodes.toggleHiddenRevoked.onclick()
  assert.ok(calls.some(c => c.op === 'cards' && c.args.includeHidden === true))
  assert.equal(nodes.roster.children.length, 3)
  const hiddenRow = nodes.roster.children.find(r => r.textContent.includes('old-client-1'))
  const restoreBtn = hiddenRow.children.find(b => b.textContent === 'Restore to list')
  assert.ok(restoreBtn, 'hidden revoked row must expose Restore to list button')
  await restoreBtn.onclick()
  assert.ok(calls.some(c => c.op === 'restore_revoked' && c.args.name === 'old-client-1'))
})

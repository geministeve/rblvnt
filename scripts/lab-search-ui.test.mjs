import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const read = rel => fs.readFileSync(fileURLToPath(new URL('../' + rel, import.meta.url)), 'utf8')
const html = read('lab/index.html')
const js = read('lab/lab.js')
const css = read('lab/lab.css')
const backupMjs = read('backup-lab.mjs')
const backupPs1 = read('scripts/backup-lab.ps1')

function makeNode(tag = 'div', textContent = '') {
  const classes = new Set()
  return {
    tag,
    textContent,
    className: '',
    value: '',
    checked: false,
    hidden: false,
    disabled: false,
    open: false,
    dataset: {},
    children: [],
    elements: {},
    options: [],
    classList: {
      toggle: (k, yes) => (yes ? classes.add(k) : classes.delete(k)),
      has: k => classes.has(k),
    },
    append(...items) { this.children.push(...items) },
    replaceChildren(...items) { this.children = [...items] },
    add(opt) { this.options.push(opt) },
    scrollIntoView() {},
    querySelector() { return makeNode('button') },
    addEventListener() {},
    setAttribute() {},
    reset() { for (const el of Object.values(this.elements)) el.value = '' },
  }
}

function createHarness(fetchHandler) {
  const nodes = {
    entry: makeNode('form'),
    filters: makeNode('form'),
    issue: makeNode('form'),
    login: makeNode('form'),
    discovery: makeNode('form'),
    mailFilters: makeNode('form'),
    dispatch: makeNode('form'),
    editor: Object.assign(makeNode('dialog'), { open: false }),
    queueSummary: Object.assign(makeNode('div'), { hidden: true }),
    heading: makeNode('h2', 'Recent entries'),
    lookupNotice: Object.assign(makeNode('div'), { hidden: true }),
    list: makeNode('div'),
    msg: makeNode('p'),
    error: makeNode('p'),
    who: makeNode('small'),
    gate: makeNode('section'),
    desk: Object.assign(makeNode('section'), { hidden: true }),
    lock: Object.assign(makeNode('button'), { hidden: true }),
    people: Object.assign(makeNode('button'), { hidden: true }),
    delegate: Object.assign(makeNode('label'), { hidden: true }),
    new: Object.assign(makeNode('button'), { hidden: true }),
    import: Object.assign(makeNode('button'), { hidden: true }),
    export: makeNode('button'),
    once: makeNode('input'),
    issued: Object.assign(makeNode('label'), { hidden: true }),
    cards: Object.assign(makeNode('section'), { hidden: true }),
    channel: Object.assign(makeNode('section'), { hidden: true }),
    skills: Object.assign(makeNode('section'), { hidden: true }),
    journal: makeNode('section'),
    more: Object.assign(makeNode('button'), { hidden: true }),
    private: makeNode('input'),
    key: makeNode('input'),
    remember: makeNode('input'),
    roster: makeNode('div'),
    rosterSummary: makeNode('small'),
    removeAllRevoked: Object.assign(makeNode('button'), { hidden: true }),
    toggleHiddenRevoked: Object.assign(makeNode('button'), { hidden: true }),
    pairList: makeNode('div'),
    managePair: Object.assign(makeNode('details'), { hidden: true }),
  }
  for (const name of ['title', 'note', 'why', 'tags', 'ref']) nodes.entry.elements[name] = makeNode('input')
  for (const name of ['q', 'kind', 'state', 'actor', 'tag', 'since', 'directed']) nodes.filters.elements[name] = makeNode('input')

  const calls = []
  const win = {}
  win.self = win.top = win
  const ctx = {
    window: win,
    location: { protocol: 'https:', hash: '', pathname: '/lab/', search: '', replace() {} },
    history: { replaceState() {} },
    URLSearchParams,
    Blob,
    URL: { createObjectURL: () => 'blob:test', revokeObjectURL() {} },
    setTimeout: fn => { fn(); return 1 },
    Option: function (text, value) { return { text, value } },
    FormData: class {
      constructor(f) {
        return Object.entries(f.elements || {}).map(([k, el]) => [k, el.value])
      }
    },
    document: {
      getElementById: id => (nodes[id] ??= makeNode('div')),
      querySelectorAll: () => [],
      createElement: tag => makeNode(tag),
    },
    fetch: async (_, options) => {
      const body = JSON.parse(options.body)
      calls.push(body)
      const data = await fetchHandler(body)
      return { ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => data ?? {} }
    },
  }
  vm.runInNewContext(js + '\nthis.__setUser = u => { me = u; writer = ["owner","writer","delegate"].includes(u.role) }', ctx)
  ctx.__setUser({ name: 'gemini-steve_4', role: 'writer' })
  return { ctx, nodes, calls }
}

function collectText(node) {
  return [node.textContent || '', ...(node.children || []).map(collectText)].filter(Boolean).join(' ')
}

test('lab/index.html, lab/lab.css, and backup scripts include ticket/SHA search hints and full-export pinning (#515/#613)', () => {
  assert.match(html, /#515.*515.*commit SHA/i)
  assert.ok(html.includes('id="searchHint"'))
  assert.ok(html.includes('id="lookupNotice"'))
  assert.match(css, /\.search-hint/)
  assert.match(css, /\.lookup-notice/)
  assert.match(css, /\.parent-context/)
  assert.match(backupMjs, /fields\s*:\s*'full'/)
  assert.match(backupPs1, /fields\s*=\s*'full'/)
})

test('lab/lab.js trims #ID/bare ID/SHA queries, displays root/event/parent & ambiguity notices, and pins fields=full on JSONL export (#515/#606/#690)', async () => {
  const { nodes, calls } = createHarness(async body => {
    if (body.op !== 'search') return {}
    if (body.args.thread === 515) {
      return {
        total: 2,
        before: null,
        items: [
          { id: 606, parent: 515, ts: '2026-12-29T15:32:47Z', actor: 'chatgpt-desk', kind: 'comment', title: 'Backend lookup', note: 'Details', current: 'open', latest: 606 },
          { id: 515, ts: '2026-12-28T01:10:03Z', actor: 'chatgpt-desk', kind: 'change', title: 'Lab Notes search: support ticket numbers', note: 'Root note', current: 'open', latest: 606 },
        ],
      }
    }
    if (body.args.q === '#606') {
      return {
        total: 1,
        before: null,
        searchMode: 'exact_id',
        lookup: {
          kind: 'id',
          query: '#606',
          targetId: 606,
          found: true,
          isEvent: true,
          parentId: 515,
          rootId: 515,
          current: 'open',
          parentTicket: { id: 515, title: 'Lab Notes search: support ticket numbers', kind: 'change', current: 'open', latest: 606 },
        },
        items: [
          { id: 606, parent: 515, parentTitle: 'Lab Notes search: support ticket numbers', ts: '2026-12-29T15:32:47Z', actor: 'chatgpt-desk', kind: 'comment', title: 'Backend lookup', note: 'Event detail', current: 'open', latest: 606 },
        ],
      }
    }
    if (body.args.q === '999999') {
      return { total: 0, before: null, searchMode: 'exact_id', lookup: { kind: 'id', query: '999999', targetId: 999999, found: false }, items: [] }
    }
    if (body.args.q === 'deadbee') {
      return {
        total: 2,
        before: null,
        searchMode: 'exact_sha',
        lookup: { kind: 'sha', query: 'deadbee', shaPrefix: 'deadbee', found: true, ambiguous: true, matchedShas: ['deadbee1111111', 'deadbee2222222'], note: 'Ambiguous commit SHA prefix matched 2 distinct SHAs; supply more hex characters to narrow.' },
        items: [
          { id: 701, ts: '2026-12-30T00:00:00Z', actor: 'gemini-steve_4', kind: 'report', title: 'Commit A', note: 'deadbee1111111', current: 'info', latest: 701 },
          { id: 702, ts: '2026-12-30T00:01:00Z', actor: 'gemini-steve_4', kind: 'report', title: 'Commit B', note: 'deadbee2222222', current: 'info', latest: 702 },
        ],
      }
    }
    if (body.args.fields === 'full') {
      return {
        total: 1,
        before: null,
        items: [{ id: 515, ts: '2026-12-28T01:10:03Z', actor: 'chatgpt-desk', kind: 'change', title: 'Root', note: 'Full un-truncated note', current: 'open', latest: 515 }],
      }
    }
    return { total: 0, before: null, items: [] }
  })

  // 1. Trimmed child event lookup (#606) renders parent context + parent thread button
  nodes.filters.elements.q.value = '   #606   '
  await nodes.filters.onsubmit({ preventDefault() {} })
  assert.equal(calls.at(-1).args.q, '#606', 'leading/trailing whitespace must be trimmed')
  assert.equal(nodes.lookupNotice.hidden, false)
  assert.match(collectText(nodes.lookupNotice), /Event #606 on parent ticket #515/)
  assert.match(nodes.heading.textContent, /Event #606 \(1\)/)
  assert.match(collectText(nodes.list), /Event on parent ticket #515/)

  // Clicking the parent thread button loads thread #515
  const threadBtn = nodes.lookupNotice.children.find(c => c.tag === 'button')
  assert.ok(threadBtn)
  await threadBtn.onclick({ preventDefault() {} })
  assert.equal(calls.at(-1).args.thread, 515)

  // 2. Missing bare ID lookup shows clean notice
  nodes.filters.elements.q.value = ' 999999 '
  await nodes.filters.onsubmit({ preventDefault() {} })
  assert.equal(calls.at(-1).args.q, '999999')
  assert.match(collectText(nodes.lookupNotice), /No Lab entry found for 999999/)
  assert.match(collectText(nodes.list), /No matching ticket or event found/)

  // 3. Ambiguous commit SHA shows warning banner with matched prefixes
  nodes.filters.elements.q.value = 'deadbee'
  await nodes.filters.onsubmit({ preventDefault() {} })
  assert.equal(nodes.lookupNotice.classList.has('warn'), true)
  assert.match(collectText(nodes.lookupNotice), /Ambiguous commit SHA prefix/)
  assert.match(collectText(nodes.lookupNotice), /deadbee11111/)
  assert.match(nodes.heading.textContent, /Commit SHA deadbee \(2\)/)

  // 4. JSONL export explicitly pins fields: 'full'
  await nodes.export.onclick({ preventDefault() {} })
  assert.equal(calls.at(-1).args.fields, 'full', 'Export JSONL must pin fields: full')
})

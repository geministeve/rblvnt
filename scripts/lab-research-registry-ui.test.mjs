import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'

const read = p => fs.readFileSync(fileURLToPath(new URL('../' + p, import.meta.url)), 'utf8')
const html = read('lab/index.html')
const js = read('lab/lab.js')
const css = read('lab/lab.css')

function makeStubHarness(fetchHandler) {
  const makeNode = (tag = 'div', textContent = '') => {
    const classes = new Set()
    const node = {
      tag,
      textContent,
      className: '',
      value: '',
      hidden: false,
      disabled: false,
      readOnly: false,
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
      reset() { for (const el of Object.values(this.elements)) el.value = '' },
      showModal() { this.open = true },
      close() { this.open = false },
      scrollIntoView() {},
      querySelector() { return makeNode('button') },
      addEventListener() {},
      setAttribute() {},
      remove() {},
    }
    return node
  }

  const nodes = {
    entry: makeNode('form'),
    filters: makeNode('form'),
    researchFilters: makeNode('form'),
    serviceFilters: makeNode('form'),
    reviewForm: makeNode('form'),
    serviceForm: makeNode('form'),
    editor: makeNode('dialog'),
    reviewDialog: makeNode('dialog'),
    serviceDialog: makeNode('dialog'),
    researchAwaiting: makeNode('div'),
    researchDeferred: makeNode('div'),
    researchActive: makeNode('div'),
    researchSummary: makeNode('small'),
    serviceList: makeNode('div'),
    serviceSummary: makeNode('small'),
    list: makeNode('div'),
    msg: makeNode('p'),
    error: makeNode('p'),
    reviewError: makeNode('p'),
    serviceError: makeNode('p'),
  }
  for (const k of ['title', 'note', 'why', 'tags', 'ref']) nodes.entry.elements[k] = makeNode('input')
  for (const k of ['decision', 'linkedTickets', 'priority', 'revisitDate', 'rationale', 'ref']) nodes.reviewForm.elements[k] = makeNode('input')
  for (const k of ['id', 'name', 'url', 'category', 'capabilities', 'freeTierLimits', 'creditCardRequired', 'potentialValue', 'status', 'tickets', 'lastVerified', 'reverifyDays', 'inventoryRef', 'rejectionRationale', 'evidence']) {
    nodes.serviceForm.elements[k] = makeNode('input')
  }
  nodes.serviceFilters.elements.category = makeNode('select')
  nodes.serviceFilters.elements.category.options.push({ value: '', text: 'All categories' })

  const navButtons = ['all', 'tasks', 'research', 'channel', 'closed', 'skills', 'registry', 'services', 'glitch'].map(v => {
    const b = makeNode('button', v)
    b.dataset.view = v
    return b
  })
  const serviceTabButtons = ['unused_leads', 'active', 'overdue', 'adopted', 'dismissed', 'inactive', 'all'].map(v => {
    const b = makeNode('button', v)
    b.dataset.sview = v
    return b
  })

  const win = {}
  win.self = win.top = win
  let promptReply = ''
  let confirmReply = true
  const calls = []
  const ctx = {
    window: win,
    location: { protocol: 'https:', hash: '', pathname: '/lab/', search: '', replace() {} },
    history: { replaceState() {} },
    URLSearchParams,
    crypto: { randomUUID: () => 'uuid-' + Math.random().toString(16).slice(2) },
    Option: function (text, value) { return { text, value } },
    FormData: class {
      constructor(f) {
        return Object.entries(f.elements || {}).map(([k, el]) => [k, el.value])
      }
    },
    document: {
      getElementById: id => (nodes[id] ??= makeNode('div')),
      querySelectorAll: sel => (sel === 'nav button' ? navButtons : sel === '#serviceTabs button' ? serviceTabButtons : []),
      createElement: tag => makeNode(tag),
    },
    prompt: () => promptReply,
    confirm: () => confirmReply,
    fetch: async (_, options) => {
      const body = JSON.parse(options.body)
      calls.push(body)
      const data = await fetchHandler(body)
      return { ok: true, headers: { get: () => 'application/json' }, json: async () => data }
    },
  }
  vm.runInNewContext(
    js + '\nthis.__setUser = u => { me = u; writer = ["owner","writer","delegate"].includes(u.role) }; this.__view = view; this.__render = render; this.__loadResearch = loadResearch; this.__loadServices = loadServices',
    ctx
  )
  return {
    ctx,
    nodes,
    calls,
    serviceTabButtons,
    setPrompt: v => { promptReply = v },
    setConfirm: v => { confirmReply = v },
  }
}

test('lab/index.html exposes Open research and Service registry tabs alongside Integrations plus review & service dialogs', () => {
  assert.ok(html.includes('data-view="research">Open research</button>'))
  assert.ok(html.includes('data-view="registry">Integrations</button><button data-view="services">Service registry</button>'))
  assert.ok(html.includes('id="researchView"'))
  assert.ok(html.includes('id="servicesView"'))
  assert.ok(html.includes('id="reviewDialog"'))
  assert.ok(html.includes('id="serviceDialog"'))
  assert.ok(html.includes('data-sview="unused_leads"'))
  assert.ok(html.includes('data-sview="dismissed"'))
  assert.ok(html.includes('data-sview="inactive"'))
  assert.match(css, /\.queue-pill\.active/)
  assert.match(css, /\.badge\.danger/)
})

test('Open Research view renders awaiting review, deferred, and active items, blocks raw Close on research cards, and submits review decisions (#296)', async () => {
  const harness = makeStubHarness(async body => {
    if (body.op === 'research_queue') {
      return {
        asOf: '2026-12-25T15:00:00Z',
        today: '2026-12-25',
        counts: { total: 3, active: 1, awaitingReview: 1, deferred: 1, overdueRevisit: 1 },
        awaitingReview: [{ id: 281, ts: '2026-12-25T01:43:21Z', actor: 'chatgpt-desk', title: 'Slot engine audit', note: 'Completed PoC', current: 'resolved', latest: 285, bucket: 'awaiting_review' }],
        deferred: [{ id: 237, ts: '2026-12-23T14:13:00Z', actor: 'chatgpt-desk', title: 'Quant Trading Vault', note: 'Deferred', current: 'resolved', latest: 310, bucket: 'deferred', review: { decision: 'wait', rationale: 'Wait for core feeds', revisitDate: '2026-12-20', overdue: true, reviewer: 'owner', reviewedAt: '2026-12-24T00:00:00Z' } }],
        active: [{ id: 289, ts: '2026-12-25T13:05:17Z', actor: 'chatgpt-desk', title: 'Audit 30 market APIs', note: 'In progress', current: 'open', latest: 289, bucket: 'active' }],
      }
    }
    if (body.op === 'research_review') {
      return { id: 320, parent: body.args.parent, decision: body.args.decision, current: 'closed', latest: 320 }
    }
    return { items: [], before: null }
  })
  harness.ctx.__setUser({ name: 'gemini-steve_4', role: 'writer' })

  // Journal render on a research ticket must NOT expose raw Close, must expose Implementation review.
  harness.ctx.__render({ id: 281, ts: '2026-12-25T01:43:21Z', actor: 'chatgpt-desk', kind: 'research', title: 'Slot engine audit', note: 'Done', current: 'resolved', latest: 285 })
  const journalCard = harness.nodes.list.children[0]
  const actionLabels = journalCard.children.at(-1).children.map(b => b.textContent)
  assert.ok(!actionLabels.includes('Close'), 'research cards must not offer raw Close')
  assert.ok(actionLabels.includes('Implementation review'))

  // Open Research view loads all three queues and surfaces overdue revisit.
  await harness.ctx.__view('research')
  assert.match(harness.nodes.researchSummary.textContent, /1 awaiting review/)
  assert.match(harness.nodes.researchSummary.textContent, /1 overdue revisit/)
  assert.equal(harness.nodes.researchAwaiting.children.length, 1)
  assert.equal(harness.nodes.researchDeferred.children.length, 1)
  assert.equal(harness.nodes.researchActive.children.length, 1)

  // Open review modal on #281 and submit Move Forward with linked implementation tickets + priority.
  const reviewBtn = harness.nodes.researchAwaiting.children[0].children.at(-1).children.find(b => b.textContent === 'Review decision')
  assert.ok(reviewBtn)
  reviewBtn.onclick()
  assert.equal(harness.nodes.reviewDialog.open, true)
  harness.nodes.reviewForm.elements.decision.value = 'move_forward'
  harness.nodes.reviewForm.elements.linkedTickets.value = '#305, 306'
  harness.nodes.reviewForm.elements.priority.value = 'high'
  harness.nodes.reviewForm.elements.rationale.value = 'Approved for V1 engine build.'
  await harness.nodes.reviewForm.onsubmit({ preventDefault() {} })
  const revCall = harness.calls.find(c => c.op === 'research_review')
  assert.ok(revCall)
  assert.deepEqual(revCall.args.linkedTickets, [305, 306])
  assert.equal(revCall.args.priority, 'high')
  assert.equal(revCall.args.decision, 'move_forward')
})

test('Service Registry view supports Unused Leads dismiss/restore, retirement, and adopted deterioration flagging (#297, #299, #300)', async () => {
  const harness = makeStubHarness(async body => {
    if (body.op === 'service_search') {
      return {
        asOf: '2026-12-25T15:00:00Z',
        today: '2026-12-25',
        total: 2,
        next: null,
        counts: { all: 23, unusedLeads: 20, adopted: 1, overdue: 1, deteriorated: 0, dismissed: 1, inactive: 1 },
        categories: ['data-feed', 'inference'],
        items: [
          {
            id: 'freeai', name: 'FreeAI.com', url: 'https://www.freeai.com/', category: 'inference',
            capabilities: 'OpenAI-compatible inference', freeTierLimits: 'Unverified', creditCardRequired: 'unknown',
            potentialValue: 'Fallback LLM', status: 'candidate', rejectionRationale: null, inventoryRef: null,
            tickets: [239], lastVerified: '2026-12-23', reverifyDays: 60, ageDays: 2, reverifyBy: '2027-02-21',
            overdue: false, deteriorationFlag: false, dismissed: false, updatedBy: 'migration', updatedAt: '2026-12-23T21:17:21Z',
          },
          {
            id: 'sec-edgar', name: 'SEC EDGAR API', url: 'https://www.sec.gov/edgar/sec-api-documentation', category: 'data-feed',
            capabilities: 'SEC filings', freeTierLimits: '10 req/sec', creditCardRequired: 'no',
            potentialValue: 'Company filings', status: 'adopted', rejectionRationale: null, inventoryRef: 'SEC EDGAR',
            tickets: [240], lastVerified: '2026-12-23', reverifyDays: 180, ageDays: 2, reverifyBy: '2027-06-21',
            overdue: false, deteriorationFlag: false, dismissed: false, updatedBy: 'migration', updatedAt: '2026-12-23T21:17:21Z',
          },
        ],
      }
    }
    if (body.op === 'service_dismiss') {
      return { action: body.args.action, auditId: 10, service: { id: body.args.id, name: 'FreeAI.com', dismissed: body.args.action === 'dismiss' } }
    }
    if (body.op === 'service_upsert') {
      return { action: 'flagged_deterioration', auditId: 11, service: { id: body.args.id, name: 'SEC EDGAR API', status: 'adopted', deteriorationFlag: true } }
    }
    return {}
  })
  harness.ctx.__setUser({ name: 'gemini-steve_4', role: 'writer' })

  await harness.ctx.__view('services')
  assert.equal(harness.nodes.serviceList.children.length, 2)
  const unusedPill = harness.serviceTabButtons.find(b => b.dataset.sview === 'unused_leads')
  assert.equal(unusedPill.textContent, 'Unused Leads (20)')

  // Dismiss candidate lead from Unused Leads queue.
  const freeaiActions = harness.nodes.serviceList.children[0].children.at(-1).children
  const dismissBtn = freeaiActions.find(b => b.textContent === 'Dismiss')
  assert.ok(dismissBtn)
  harness.setPrompt('Out of scope for Q1')
  await dismissBtn.onclick()
  const dismCall = harness.calls.find(c => c.op === 'service_dismiss')
  assert.ok(dismCall)
  assert.equal(dismCall.args.id, 'freeai')
  assert.equal(dismCall.args.action, 'dismiss')
  assert.equal(dismCall.args.reason, 'Out of scope for Q1')

  // Adopted service has NO Dismiss button, HAS Flag deterioration button.
  const secActions = harness.nodes.serviceList.children[1].children.at(-1).children
  assert.ok(!secActions.some(b => b.textContent === 'Dismiss'))
  const flagBtn = secActions.find(b => b.textContent === 'Flag deterioration')
  assert.ok(flagBtn)
  harness.setPrompt('Frequent 429 rate limiting observed across filings endpoint')
  await flagBtn.onclick()
  const flagCall = harness.calls.find(c => c.op === 'service_upsert')
  assert.ok(flagCall)
  assert.equal(flagCall.args.id, 'sec-edgar')
  assert.equal(flagCall.args.deteriorationFlag, true)
})

test('onboarding docs (AGENTS.md, LAB.md, lab/LAB.md, lab/guide.html) cover Open Research, Service Registry MCP, and Unused Leads', () => {
  const agents = read('AGENTS.md')
  const labMd = read('LAB.md')
  const labCopy = read('lab/LAB.md')
  const guide = read('lab/guide.html')

  assert.equal(labMd, labCopy, 'lab/LAB.md must match LAB.md byte for byte')
  for (const term of ['lab_research_queue', 'lab_research_review', 'lab_service_search', 'lab_service_upsert', 'lab_service_dismiss', 'move_forward']) {
    assert.ok(agents.includes(term), 'AGENTS.md missing ' + term)
    assert.ok(labMd.includes(term), 'LAB.md missing ' + term)
    assert.ok(guide.includes(term), 'lab/guide.html missing ' + term)
  }
  assert.doesNotMatch(guide, /<script\b|\s(?:on\w+|style)\s*=|javascript:/i)
})

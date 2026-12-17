import test from 'node:test'
import assert from 'node:assert/strict'
import { buildServer } from './server.js'
import { registerTools } from './tools.js'

async function setup(t) {
  const logs = []
  const server = buildServer(line => logs.push(JSON.parse(line)))
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  return { logs, request: (path, method = 'GET') =>
    fetch('http://127.0.0.1:' + server.address().port + path, { method }) }
}

test('health probe and request correlation omit query strings', async t => {
  const { request, logs } = await setup(t)
  const res = await request('/healthz?private=test')
  assert.equal(res.status, 200)
  assert.equal((await res.json()).service, 'rblvnt.agents')
  assert.equal(logs[0].id, res.headers.get('x-request-id'))
  assert.ok(!JSON.stringify(logs).includes('private'))
  const head = await request('/healthz', 'HEAD')
  assert.equal(head.status, 200)
  assert.equal(await head.text(), '')
})
test('health rejects writes', async t => {
  const { request } = await setup(t)
  const res = await request('/healthz', 'POST')
  assert.equal(res.status, 405)
  assert.equal(res.headers.get('allow'), 'GET, HEAD')
})
test('no public MCP, discovery or tool handlers', async t => {
  const { request } = await setup(t)
  for (const path of ['/', '/mcp', '/tools', '/.well-known/mcp.json']) {
    for (const method of ['GET', 'POST']) assert.equal((await request(path, method)).status, 404)
  }
  registerTools({ registerTool() { assert.fail('unexpected tool') } })
})

import worker, { identity } from './worker.js'
import metadata from './package.json' with { type: 'json' }
test('Worker fetch handles probes and no MCP traffic', async () => {
  assert.deepEqual(identity, { name: metadata.name, version: metadata.version })
  for (const [path, method, status] of [
    ['/healthz', 'GET', 200], ['/healthz', 'HEAD', 200],
    ['/healthz', 'POST', 405], ['/mcp', 'POST', 404], ['/', 'GET', 404]
  ]) {
    const res = await worker.fetch(new Request('https://example.org' + path, { method }))
    assert.equal(res.status, status)
    if (method === 'HEAD') assert.equal(await res.text(), '')
    if (method === 'GET' && status === 200) assert.equal((await res.json()).service, identity.name)
  }
})

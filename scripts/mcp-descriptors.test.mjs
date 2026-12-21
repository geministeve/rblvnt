import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'

test('public MCP descriptors identify the same service and release', () => {
  const read = path => JSON.parse(readFileSync(new URL('../'+path, import.meta.url)))
  const server = read('server.json')
  const card = read('.well-known/ai-catalog.json').entries.find(entry => entry.data.name === server.name)
  assert.ok(card)
  assert.match(server.version, /^\d+\.\d+\.\d+$/)
  assert.equal(card.data.version, server.version)
  if (process.env.MCP_RELEASE_VERSION) assert.equal(server.version, process.env.MCP_RELEASE_VERSION)
})

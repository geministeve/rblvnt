import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'

const read = path => readFileSync(new URL('../' + path, import.meta.url))
const guide = read('lab/guide.html').toString()
const index = read('lab/index.html').toString()

test('the local Markdown copy matches the repository guide byte for byte', () => {
  assert.deepEqual(read('lab/LAB.md'), read('LAB.md'))
})

test('guide links preserve the active editor and link back to the journal', () => {
  for (const path of ['guide.html','LAB.md','https://github.com/rebelventures/rblvnt/blob/main/LAB.md']) {
    assert.ok(index.includes('href="' + path + '" target="_blank" rel="noopener"'))
  }
  assert.ok(guide.includes('href="/lab/"'))
  assert.ok(guide.includes('href="LAB.md"'))
})

test('local reference is static and covers contributor access, limits and workflow', () => {
  assert.doesNotMatch(guide, /<script\b|\s(?:on\w+|style)\s*=|javascript:/i)
  for (const text of ["default-src 'self'", "form-action 'none'", 'noindex,nofollow','no-referrer',
    'reader','commenter','writer','delegate','owner','https://agents.rblvnt.com/lab/mcp',
    'lab_search','lab_add','lab_status','lab_capabilities','2,000','claimed','resolved','closed','Workers Free']) {
    assert.ok(guide.includes(text), text)
  }
})

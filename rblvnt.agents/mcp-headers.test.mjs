import test from 'node:test';
import assert from 'node:assert/strict';
import worker, {handle} from './worker.js';

function assertSecHeaders(res, label) {
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff', `${label} missing XCTO`);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer', `${label} missing Referrer-Policy`);
  assert.equal(res.headers.get('strict-transport-security'), 'max-age=31536000', `${label} missing HSTS`);
}

test('Worker emits baseline security headers on /healthz, /, /tips, and /lab', async () => {
  assertSecHeaders(handle('/healthz', 'GET', () => {}), '/healthz');
  const rootRes = await worker.fetch(new Request('https://agents.rblvnt.com/'), {}, { waitUntil() {} });
  assert.equal(rootRes.status, 200);
  assertSecHeaders(rootRes, '/');
  const tipsRes = await worker.fetch(new Request('https://agents.rblvnt.com/tips'), {}, { waitUntil() {} });
  assert.equal(tipsRes.status, 200);
  assertSecHeaders(tipsRes, '/tips');
  const labRes = await worker.fetch(new Request('https://agents.rblvnt.com/lab', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"op":"me"}' }), {}, { waitUntil() {} });
  assert.equal(labRes.status, 401);
  assertSecHeaders(labRes, '/lab');
});

test('company_filings invalid args returns helpful -32602 message without reflecting unknown tool names', async () => {
  const env = { OBS: { prepare: () => ({ bind() { return this; }, all: async () => ({ results: [] }), first: async () => null, run: async () => ({ meta: {} }) }), batch: async () => [] } };
  const badArgs = await worker.fetch(new Request('https://agents.rblvnt.com/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'company_filings', arguments: { ticker: 'AAPL' } } }),
  }), env, { waitUntil() {} });
  assertSecHeaders(badArgs, '/mcp invalid arguments');
  const badBody = await badArgs.json();
  assert.equal(badBody.error.code, -32602);
  assert.match(badBody.error.message, /Invalid arguments for company_filings/);
  assert.match(badBody.error.message, /Required: cik/);

  const unknown = await worker.fetch(new Request('https://agents.rblvnt.com/mcp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'bogus_tool', arguments: {} } }),
  }), env, { waitUntil() {} });
  const unkBody = await unknown.json();
  assert.equal(unkBody.error.code, -32602);
  assert.equal(unkBody.error.message, 'Unknown tool');
});

test('security headers cover protocol errors and unauthenticated Lab requests', async () => {
  for (const [path, options, status] of [
    ['/mcp', {}, 405],
    ['/mcp', {method:'POST',headers:{Origin:'https://example.invalid'}}, 403],
    ['/lab/mcp', {method:'POST',headers:{'Content-Type':'application/json'},body:'{}'},401],
  ]) {
    const response = await worker.fetch(new Request('https://agents.rblvnt.com'+path,options), {}, {waitUntil(){}});
    assert.equal(response.status,status);
    assertSecHeaders(response,path);
    if(path.startsWith('/lab'))assert.match(response.headers.get('cache-control'),/no-store/);
  }
});

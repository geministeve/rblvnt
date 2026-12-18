import test from 'node:test'
import assert from 'node:assert/strict'
import { buildServer } from './server.js'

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
import worker from './worker.js'
async function rpc(method,params={},id=1,headers={}) {
  const r=await worker.fetch(new Request('https://agents.rblvnt.com/mcp',{method:'POST',
    headers:{'Content-Type':'application/json',...headers},body:JSON.stringify({jsonrpc:'2.0',method,params,...(id===null?{}:{id})})}))
  return r.status===200?(await r.json()):r.status
}
test('initialize, notify, list and call',async()=>{
  assert.equal((await rpc('initialize',{protocolVersion:'2025-06-18'})).result.protocolVersion,'2025-06-18')
  assert.equal(await rpc('notifications/initialized',{},null),202)
  assert.equal((await rpc('tools/list')).result.tools.length,3)
  const r=await rpc('tools/call',{name:'apocalypse_meter'})
  assert.equal(r.result.structuredContent.fourthTurning.assumedEndYear,2033)
})
test('reject untrusted origins, bad arguments and unknown names',async()=>{
  assert.equal(await rpc('ping',{},1,{Origin:'https://evil.example'}),403)
  for(const params of [{name:'other'},{name:'bitcoin_cycle',arguments:{url:'bad'}},{name:'market_snapshot',arguments:{market:'other'}}])
    assert.equal((await rpc('tools/call',params)).error.code,-32602)
})
test('incomplete feeds fail closed',async t=>{
  t.mock.method(globalThis,'fetch',async()=>Response.json([]))
  for(const name of ['bitcoin_cycle','market_snapshot']) assert.equal((await rpc('tools/call',{name})).result.isError,true)
})
test('daily phase and Pi inputs use completed UTC days',async t=>{
  const series=[0,100,-0.1,1,0.9,...Array(9).fill(1)].map((value,i)=>({index:'day1',start:1,
    data:Array.from({length:540},(_,k)=>i?value:new Date(Date.now()-(539-k)*86400000).toISOString().slice(0,10))}))
  t.mock.method(globalThis,'fetch',async()=>Response.json(series))
  const data=(await rpc('tools/call',{name:'bitcoin_cycle'})).result.structuredContent
  assert.equal(data.phase,'Accumulation')
  assert.equal(data.piCycle.doubleMa350,200)
  assert.equal(data.behindLatestClose,false)
})

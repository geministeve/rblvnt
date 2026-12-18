import worker,{report} from './worker.js'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import test from 'node:test'

const tool='bitcoin_cycle'
function setup(){
  const db=new DatabaseSync(':memory:')
  db.exec(readFileSync('schema.sql','utf8'))
  const OBS={prepare(q){
    const stmt=(...args)=>({bind:stmt,run(){
      const results=db.prepare(q).all(...args)
      return {results,meta:db.prepare('SELECT changes() changes').get()}
    }})
    return stmt()
  },async batch(items){return items.map(s=>s.run())}}
  const request=(path,data,method='POST',headers={})=>worker.fetch(new Request('https://agents.rblvnt.com/'+path,{
    method,headers:{'Content-Type':'application/json','CF-Connecting-IP':'192.0.2.1',...headers},
    body:data===undefined?undefined:JSON.stringify(data)}),{OBS},{waitUntil(){}})
  const send=async args=> (await request('mcp',{jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'submit_feedback',arguments:args}})).json()
  return {db,OBS,request,send}
}
test('web and MCP feedback stay separate from activity',async()=>{
  const {db,OBS,request,send}=setup()
  const catalog=await (await request('',undefined,'GET')).json()
  assert.equal(catalog.tools.length,5)
  const card=catalog.tools.find(t=>t.name==='submit_feedback')
  assert.equal(card.annotations.readOnlyHint,false)
  assert.equal(card.inputSchema.properties.tool.enum.length,3)
  assert.equal((await request('feedback',{tool,rating:5})).status,201)
  assert.equal((await send({tool,comment:'  private note  '})).result.isError,false)
  assert.equal((await send({tool,rating:1,comment:'needs work'})).result.isError,false)
  const rows=db.prepare('SELECT * FROM feedback ORDER BY id').all()
  assert.deepEqual(rows.map(x=>[x.channel,x.rating,x.comment]),[['web',5,null],['mcp',null,'private note'],['mcp',1,'needs work']])
  assert.ok(!JSON.stringify(rows).includes('192.0.2.1'))
  const publicData=await report(OBS)
  assert.equal(publicData.week,0)
  assert.deepEqual(publicData.recent,[])
  assert.ok(!JSON.stringify(publicData).includes('private note'))
})
test('validation, origins, size and write failures',async()=>{
  const {request,send,OBS}=setup()
  for(const args of [null,{},[],{tool},{tool,rating:'5'},{tool,rating:1.5},{tool,rating:0},{tool,rating:6},
    {tool,comment:' '},{tool,comment:'a\nb'},{tool,comment:'a'.repeat(201)},{tool:'other',rating:3},{tool,rating:4,extra:true}]){
    assert.equal((await request('feedback',args)).status,400)
    assert.equal((await send(args)).error.code,-32602)
  }
  assert.equal((await request('feedback',undefined,'GET')).status,405)
  assert.equal((await request('feedback',{tool,rating:4},'POST',{Origin:'https://other.example'})).status,403)
  assert.equal((await request('feedback',{tool,comment:'a'.repeat(5000)})).status,413)
  const pre=await request('feedback',undefined,'OPTIONS',{Origin:'https://rblvnt.com'})
  assert.equal(pre.status,204)
  assert.equal(pre.headers.get('Access-Control-Allow-Origin'),'https://rblvnt.com')
  OBS.batch=async()=>{throw Error()}
  assert.equal((await request('feedback',{tool,rating:4})).status,503)
  assert.equal((await send({tool,rating:4})).result.isError,true)
})
test('shared duplicate protection, hourly quota, cleanup and network isolation',async()=>{
  const {request,send,db}=setup()
  const post=(comment,headers)=>request('feedback',{tool,comment},'POST',headers)
  assert.equal((await post('old')).status,201)
  db.exec("UPDATE feedback SET ts=0")
  for(let i=0;i<10;i++)assert.equal((await post('card '+i)).status,201)
  assert.equal((await send({tool,comment:'different'})).result.isError,true)
  assert.equal((await post('new')).status,429)
  const headers={'CF-Connecting-IP':'192.0.2.2'}
  assert.equal((await post('new',headers)).status,201)
  assert.equal((await post('new',headers)).status,429)
  assert.equal(db.prepare('SELECT COUNT(*) n FROM feedback').get().n,11)
})

test('tips are read-only, never counted as product usage and cannot accept payment instructions',async t=>{
  const {request,send,OBS}=setup()
  t.mock.method(globalThis,'fetch',()=>{throw Error('Unexpected external call')})
  const listing=await (await request('mcp',{jsonrpc:'2.0',id:1,method:'tools/list'})).json()
  const tool=listing.result.tools.find(t=>t.name==='get_tip_info')
  assert.equal(tool.annotations.readOnlyHint,true)
  const call=async args=>(await request('mcp',{jsonrpc:'2.0',id:2,method:'tools/call',
    params:{name:'get_tip_info',arguments:args}})).json()
  const info=await (await request('tips',undefined,'GET')).json()
  assert.equal(info.address,'1532_special@strike.me')
  assert.equal(info.optional,true)
  assert.equal(info.accessRequiresPayment,false)
  for(const args of [{},undefined])assert.deepEqual((await call(args)).result.structuredContent,info)
  for(const args of [null,[],{amount:1},{address:'other'}])assert.equal((await call(args)).error.code,-32602)
  assert.equal((await send({tool:'get_tip_info',rating:4})).error.code,-32602)
  assert.equal((await request('tips',{})).status,404)
  assert.equal((await report(OBS)).week,0)
  assert.equal(globalThis.fetch.mock.calls.length,0)
})

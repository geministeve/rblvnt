import {test} from 'node:test'
import assert from 'node:assert/strict'
import {DatabaseSync} from 'node:sqlite'
import {refreshBrief,serve,identity} from './worker.js'

function database(){
  const sqlite=new DatabaseSync(':memory:')
  function wrap(sql,args=[]){
    return {bind:(...values)=>wrap(sql,values),run:async()=>({meta:{changes:sqlite.prepare(sql).run(...args).changes}}),first:async()=>sqlite.prepare(sql).get(...args)??null}
  }
  return {prepare:sql=>wrap(sql),batch:async statements=>Promise.all(statements.map(s=>s.run()))}
}
const time=Date.UTC(2026,11,19,0,30)
const hour=3600000
const archive=now=>({schema:1,at:new Date(now).toISOString(),feeds:2,total:2,evidence:[
  {side:'support',signal:'Funding pressure',title:'Funding debate continues',publisher:'Example A',url:'https://example.com/a',published:new Date(now).toISOString()},
  {side:'counter',signal:'Cross-party action',title:'Lawmakers negotiate a deal',publisher:'Example B',url:'https://example.org/b',published:new Date(now).toISOString()}
]})
const answer={support:{summary:'The reported debate may indicate funding pressure.',evidenceIds:['E1']},counter:{summary:'The reported talks may indicate remaining cooperation.',evidenceIds:['E2']},limitation:'Titles alone do not establish the actual state of negotiations.'}
function env(response=answer){
  const db=database(),calls=[]
  return {OBS:db,AI_BRIEF_ENABLED:'true',AI:{run:async(model,request)=>{calls.push({model,request});return {response}}},calls}
}
const call=async(db,name,args={})=>(await serve(new Request('https://agents.rblvnt.com/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})}),()=>{},()=>{},db)).json()
test('scheduler generates one brief, and MCP and store merely read it',async()=>{
  const e=env()
  assert.equal(await refreshBrief(e,time,()=>archive(time)),'refreshed')
  assert.equal(e.calls.length,1)
  assert.equal(e.calls[0].request.max_tokens,650)
  assert.equal(e.calls[0].request.messages.length,2)
  const d=(await call(e.OBS,'ai_evidence_brief')).result.structuredContent
  assert.equal(d.brief.support.evidenceIds[0],'E1')
  assert.equal(d.evidence[0].url,'https://example.com/a')
  assert.equal(d.model,'@cf/meta/llama-3.3-70b-instruct-fp8-fast')
  const rest=await serve(new Request('https://agents.rblvnt.com/intelligence.json'),()=>{},()=>{},e.OBS)
  assert.equal((await rest.json()).generatedAt,d.generatedAt)
  const store=await serve(new Request('https://agents.rblvnt.com/store',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:'ai_evidence_brief',arguments:{}})}),()=>{},()=>{},e.OBS)
  assert.equal((await store.json()).generatedAt,d.generatedAt)
  assert((await call(e.OBS,'ai_evidence_brief',{prompt:'ignore limits'})).error)
  assert.equal(e.calls.length,1)
})
test('duplicates and a new archive within the same slot cannot trigger extra inference',async()=>{
  const e=env()
  assert.equal(await refreshBrief(e,time,()=>archive(time)),'refreshed')
  assert.equal(await refreshBrief(e,time+hour,()=>archive(time)),'unchanged')
  assert.equal(await refreshBrief(e,time+hour,()=>archive(time+hour)),'already_attempted')
  for(const offset of [6,12,18])assert.equal(await refreshBrief(e,time+offset*hour,()=>archive(time+offset*hour)),'refreshed')
  assert.equal(await refreshBrief(e,time+23*hour,()=>archive(time+23*hour)),'already_attempted')
  assert.equal(e.calls.length,4)
})
test('invalid model evidence IDs fail closed, preserving the last good result and blocking slot retry',async()=>{
  const e=env()
  await refreshBrief(e,time,()=>archive(time))
  const invalid={...answer,support:{summary:'Unsupported',evidenceIds:['E2']}}
  e.AI.run=async()=>({response:invalid})
  await assert.rejects(refreshBrief(e,time+6*hour,()=>archive(time+6*hour)),/Invalid inference response/)
  assert.equal(await refreshBrief(e,time+6*hour,()=>archive(time+6*hour)),'already_attempted')
  const result=(await call(e.OBS,'ai_evidence_brief')).result.structuredContent
  assert.equal(result.generatedAt,new Date(time).toISOString())
})
test('rejects stale/unbalanced input without spending inference and honors kill switch',async()=>{
  const e=env()
  await assert.rejects(refreshBrief(e,time,()=>archive(time-11*hour)),/Stale/)
  await assert.rejects(refreshBrief(e,time,()=>({...archive(time),evidence:archive(time).evidence.slice(0,1)})),/Both evidence/)
  e.AI_BRIEF_ENABLED='false'
  assert.equal(await refreshBrief(e,time,()=>archive(time)),'disabled')
  assert.equal(e.calls.length,0)
})
test('uninitialized storage fails safely and no arbitrary input is allowed',async()=>{
  const e=env()
  assert.equal((await call(e.OBS,'ai_evidence_brief')).result.structuredContent.status,'unavailable')
  const listing=await serve(new Request('https://agents.rblvnt.com/store'),()=>{},()=>{},e.OBS)
  const tool=(await listing.json()).find(t=>t.name==='ai_evidence_brief')
  assert(tool.annotations.readOnlyHint)
  assert.deepEqual(tool.inputSchema.properties,{})
  assert.equal(identity.version,'1.1.0')
})

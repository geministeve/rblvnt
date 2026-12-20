import {test} from 'node:test'
import assert from 'node:assert/strict'
import {DatabaseSync} from 'node:sqlite'
import {refreshBrief,serve,identity} from './worker.js'

function database(){
  const sqlite=new DatabaseSync(':memory:')
  function wrap(sql,args=[]){
    return {bind:(...values)=>wrap(sql,values),run:async()=>({meta:{changes:sqlite.prepare(sql).run(...args).changes}}),all:async()=>({results:sqlite.prepare(sql).all(...args)}),first:async()=>sqlite.prepare(sql).get(...args)??null}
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
  assert.equal(identity.version,'1.3.0')
})

function grant(e,p){
  Object.assign(e,{[p+'_FREE_CALLS']:'2',[p+'_FREE_ONLY']:'true',[p+'_API_KEY']:'fake-key',
    [p+'_FREE_UNTIL']:new Date(time+5*24*hour).toISOString()})
}
test('free fallback uses a daily lock, permanent ceiling and redacted history',async t=>{
  const e=env(null)
  grant(e,'GROQ')
  const mock=t.mock.method(globalThis,'fetch',async(url,options)=>{
    assert.equal(JSON.parse(options.body).model,'openai/gpt-oss-120b')
    return Response.json({choices:[{message:{content:JSON.stringify(answer)}}]})
  })
  const run=h=>refreshBrief(e,time+h*hour,()=>archive(time+h*hour))
  await run(0)
  await assert.rejects(run(6))
  await run(24)
  await assert.rejects(run(48))
  assert.equal(mock.mock.callCount(),2)
  const worker=(await import('./worker.js')).default
  const status=await (await worker.fetch(new Request('https://agents.rblvnt.com/glitch.json'),e)).json()
  assert.equal(status.providers.groq.remaining,0)
  assert(!JSON.stringify(status).includes('fake-key'))
  assert.equal((await call(e.OBS,'ai_evidence_brief')).result.structuredContent.provider,'groq')
})
test('invalid or expired grants and a key alone cannot trigger network traffic',async t=>{
  const e=env(null)
  grant(e,'GROQ')
  e.GROQ_FREE_CALLS='31'
  e.EXA_API_KEY='fake-key'
  grant(e,'OPENROUTER')
  e.OPENROUTER_FREE_UNTIL=new Date(time).toISOString()
  const mock=t.mock.method(globalThis,'fetch',async()=>{throw Error()})
  await assert.rejects(refreshBrief(e,time,()=>archive(time)))
  assert.equal(mock.mock.callCount(),0)
})
test('outage consumes reservation, free router takes over, search reads only government leads',async t=>{
  const e=env()
  e.AI.run=async()=>{throw Error()}
  for(const p of ['GROQ','OPENROUTER','EXA','TAVILY','FIRECRAWL'])grant(e,p)
  const calls=[]
  t.mock.method(globalThis,'fetch',async(url,options)=>{
    const body=JSON.parse(options.body)
    calls.push(body)
    if(url.includes('groq')||url.includes('exa.ai'))return new Response('',{status:429})
    if(url.includes('openrouter'))return Response.json({choices:[{message:{content:JSON.stringify(answer)}}]})
    if(url.includes('tavily'))return Response.json({results:[{url:'https://example.org/'},{title:'Budget',url:'https://www.cbo.gov/'}]})
    return Response.json({success:true,data:{markdown:'Public report'}})
  })
  const runs=await Promise.all([1,2].map(()=>refreshBrief(e,time,()=>archive(time))))
  assert(runs.includes('refreshed'))
  assert.equal(calls.length,5)
  assert.equal(calls[1].model,'openrouter/free')
  assert.equal(calls[4].url,'https://www.cbo.gov/')
  const row=await e.OBS.prepare('SELECT body FROM glitch_memory').first()
  assert.equal(JSON.parse(row.body).lead.excerpt,'Public report')
  await assert.rejects(refreshBrief(e,time+6*hour,()=>archive(time+6*hour)))
  assert.equal(calls.length,5)
})

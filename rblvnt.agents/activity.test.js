import worker,{report} from './worker.js'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import test from 'node:test'
test('D1 activity separates checks, fails safely and omits private fields',async()=>{
 const db=new DatabaseSync(':memory:')
 db.exec(readFileSync('schema.sql','utf8'))
 const OBS={prepare:q=>({bind:(...values)=>()=>({results:db.prepare(q).all(...values)})}),batch:async stmts=>stmts.map(s=>s())}
 let pending,sid=''
 async function send(method,params){
   const r=await worker.fetch(new Request('https://agents.rblvnt.com/mcp',{method:'POST',headers:{'Content-Type':'application/json','Mcp-Session-Id':sid},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})}),{OBS},{waitUntil:p=>pending=p})
   await pending
   sid=r.headers.get('Mcp-Session-Id')||sid
 }
 await send('initialize',{clientInfo:{name:'Claude Desktop private@example.org'}})
 await send('tools/call',{name:'apocalypse_meter'})
 await send('tools/call',{name:'private',arguments:{secret:true}})
 const id=sid
 await send('initialize',{clientInfo:{name:'rblvnt-release-check'}})
 await send('tools/list',{})
 const data=await report(OBS)
 assert.deepEqual(data.signals.traffic.map(x=>x.category).sort(),['MCP client','Other name'])
 assert.equal(data.repeat,1)
 assert.equal(data.checks,2)
 assert.equal(data.recent.length,3)
 assert.equal(data.recent[0].ok,0)
 assert.equal(data.recent[0].client,'Claude')
 assert.equal(data.week,2)
 assert.ok(!JSON.stringify(data).includes(id))
 assert.ok(!/private|secret/.test(JSON.stringify(db.prepare('select * from events').all())))
 assert.equal((await report(OBS,Date.now()+8*86400000)).recent.length,0)
})

import {visitor,category} from './worker.js'
test('count only subsequent calls, once per linked discovery session',async()=>{
 const db=new DatabaseSync(':memory:')
 db.exec(readFileSync('schema.sql','utf8'))
 const OBS={prepare:q=>({bind:(...values)=>()=>({results:db.prepare(q).all(...values)})}),batch:async stmts=>stmts.map(s=>s())}
 const now=Date.now()
 function event(sid,kind,ok=1,ts=now){
   db.prepare("INSERT INTO events(ts,kind,client,sid,country,ok) VALUES(?,?,'Claude',?,'',?)").run(ts,kind,sid,ok)
 }
 for(const sid of ['a','b','c','','d']){
   event(sid,'bitcoin_cycle')
   event(sid,'discover')
   event(sid,'discover')
 }
 event('a','unknown',0)
 event('b','market_snapshot',0)
 event('c','bitcoin_cycle')
 event('c','bitcoin_cycle')
 event('','bitcoin_cycle')
 event('expired','discover',1,now-86400001)
 event('expired','bitcoin_cycle')
 assert.deepEqual({... (await report(OBS,now)).funnel},{discovered:4,attempted:3,used:1})
 assert.equal((await report(OBS,now+86400001)).funnel.discovered,0)
})
test('traffic hints, key rotation, visitor opt out and missing configuration',async()=>{
 const req=new Request('https://agents.rblvnt.com',{headers:{'CF-Connecting-IP':'192.0.2.1','User-Agent':'ExampleBot'}})
 const key='x'.repeat(32)
 assert.equal(category(req,'Client'),'Crawler')
 assert.equal(category(req,'rblvnt-release-check'),'Internal check')
 assert.equal(await visitor(req,undefined,0),'')
 const id=await visitor(req,key,0)
 assert.ok(id && !id.includes('192.0.2.1'))
 assert.equal(id,await visitor(req,key,60000))
 assert.notEqual(id,await visitor(req,key,7*86400000))
 req.headers.set('Sec-GPC','1')
 assert.equal(await visitor(req,key,0),'')
})

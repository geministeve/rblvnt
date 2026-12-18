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

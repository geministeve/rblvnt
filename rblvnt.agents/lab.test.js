import test from 'node:test'
import assert from 'node:assert/strict'
import {DatabaseSync} from 'node:sqlite'
import {createHash} from 'node:crypto'
import worker from './worker.js'
const key=crypto.randomUUID()+crypto.randomUUID()
const sqlite=new DatabaseSync(':memory:')
const wrap=(sql,args=[])=>({
 bind:(...v)=>wrap(sql,v),run:()=>{const r=sqlite.prepare(sql).run(...args);return {meta:{changes:r.changes,last_row_id:r.lastInsertRowid}}},
 all:()=>({results:sqlite.prepare(sql).all(...args)}),first:()=>sqlite.prepare(sql).get(...args)
})
const env={LAB_OWNER_SHA:createHash('sha256').update(key).digest('hex'),OBS:{prepare:wrap,batch:list=>list.map(q=>q.run())}}
async function api(op,args={},token=key,path='/lab',origin='https://rblvnt.com'){
 const r=await worker.fetch(new Request('https://agents.rblvnt.com'+path,{method:'POST',headers:{origin,Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(path==='/lab'?{op,args}:{jsonrpc:'2.0',id:1,method:op,params:args})}),env,{})
 return {code:r.status,...await r.json()}
}
test('private Lab lifecycle, FTS, task conflicts and attribution',async()=>{
 assert.equal((await api('me',{},'bad')).code,401)
 assert.equal((await api('me',{},key,'/lab','https://example.org')).code,403)
 assert.equal((await api('me')).role,'owner')
 const registry=await api('search',{kind:'integration',limit:50})
 assert.ok(registry.items.length>=35)
 assert.equal((await api('search',{q:'thrust'})).items[0].title,'Sina Finance')
 const delegate=(await api('issue',{name:'local',role:'delegate'})).key
 const writer=(await api('issue',{name:'second',role:'writer'})).key
 const comment=(await api('issue',{name:'review',role:'commenter'})).key
 const note={kind:'idea',title:'New feature',note:'Test something',directed:'owner',state:'open',requestId:'one'}
 assert.equal((await api('add',note,writer)).code,403)
 assert.equal((await api('add',{...note,actor:'owner'},delegate)).code,400)
 const {id}=await api('add',note,delegate)
 assert.ok(id)
 assert.equal((await api('add',note,delegate)).code,409)
 const task={parent:id,state:'claimed',note:'Working'}
 const pair=await Promise.all([api('status',task,writer),api('status',task,delegate)])
 assert.deepEqual(pair.map(x=>x.code).sort(),[200,409])
 const record=(await api('search',{state:'claimed',directed:'owner'})).items[0]
 assert.equal(record.actor,'local')
 assert.equal((await api('status',{...task,state:'resolved'},record.holder==='local'?writer:delegate)).code,409)
 assert.equal((await api('add',{kind:'comment',parent:id,note:'Thanks'},comment)).code,200)
 assert.equal((await api('search',{thread:id})).items.length,3)
 assert.equal((await api('status',{...task,state:'resolved'})).code,200)
 assert.equal((await api('search',{state:'claimed'})).items.length,0)
 const p=await api('search',{limit:2})
 assert.ok((await api('search',{before:p.before})).items[0].id<p.before)
 assert.equal((await api('tools/list',{},comment,'/lab/mcp')).result.tools.length,2)
 assert.ok((await api('tools/call',{name:'lab_search',arguments:{q:'thrust'}},writer,'/lab/mcp')).result.content[0].text.includes('Sina'))
 await api('revoke',{name:'local'})
 assert.equal((await api('me',{},delegate)).code,401)
 let pending
 await worker.scheduled({}, {...env,AI:{},AI_BRIEF_ENABLED:'true',OBS:{...env.OBS,batch:list=>{if(list.length===4)throw Error('simulated');return env.OBS.batch(list)}}},{waitUntil:p=>pending=p})
 await pending
 assert.equal((await api('search',{actor:'glitch'})).items.length,1)
})

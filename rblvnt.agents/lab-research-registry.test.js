import test from 'node:test'
import assert from 'node:assert/strict'
import {DatabaseSync} from 'node:sqlite'
import {createHash} from 'node:crypto'
import worker from './worker.js'

const key=crypto.randomUUID()+crypto.randomUUID()
const sqlite=new DatabaseSync(':memory:')
const wrap=(sql,args=[])=>({
 bind:(...v)=>wrap(sql,v),
 run:()=>{
   const total=()=>sqlite.prepare('SELECT total_changes() n').get().n
   const before=total()
   const r=sqlite.prepare(sql).run(...args)
   return {meta:{changes:total()-before,last_row_id:r.lastInsertRowid}}
 },
 all:()=>({results:sqlite.prepare(sql).all(...args)}),
 first:()=>sqlite.prepare(sql).get(...args)
})
const env={
 LAB_OWNER_SHA:createHash('sha256').update(key).digest('hex'),
 OBS:{prepare:wrap,batch:list=>list.map(q=>q.run())}
}
async function api(op,args={},token=key,path='/lab',origin='https://rblvnt.com'){
 const r=await worker.fetch(new Request('https://agents.rblvnt.com'+path,{
   method:'POST',
   headers:{origin,Authorization:'Bearer '+token,'Content-Type':'application/json'},
   body:JSON.stringify(path==='/lab'?{op,args}:{jsonrpc:'2.0',id:1,method:op,params:args})
 }),env,{})
 return {code:r.status,...await r.json()}
}
async function mcp(token,name,args={}){
 const res=await api('tools/call',{name,arguments:args},token,'/lab/mcp')
 assert.equal(res.code,200)
 return res.result
}

test('MCP tools/list exposes Open Research, Service Registry, and Unused Leads tools by role (#296, #298, #299)',async()=>{
 await api('me')
 const reader=(await api('issue',{name:'reg-reader',role:'reader'})).key
 const commenter=(await api('issue',{name:'reg-commenter',role:'commenter'})).key
 const desk=(await api('issue',{name:'vesper-desk',role:'writer'})).key
 const steve=(await api('issue',{name:'steve-eng',role:'writer'})).key

 const init=await api('initialize',{protocolVersion:'2025-06-18'},desk,'/lab/mcp')
 assert.equal(init.result.serverInfo.version,'1.2.0')

 const readerTools=(await api('tools/list',{},reader,'/lab/mcp')).result.tools
 const commenterTools=(await api('tools/list',{},commenter,'/lab/mcp')).result.tools
 const deskTools=(await api('tools/list',{},desk,'/lab/mcp')).result.tools
 const steveTools=(await api('tools/list',{},steve,'/lab/mcp')).result.tools

 assert.equal(readerTools.length,7)
 assert.equal(commenterTools.length,10)
 assert.equal(deskTools.length,14)
 assert.equal(steveTools.length,14)

 for(const name of ['lab_research_queue','lab_service_search']){
   const t=readerTools.find(x=>x.name===name)
   assert.ok(t,'missing read tool '+name)
   assert.equal(t.annotations.readOnlyHint,true)
   assert.equal(t.annotations.destructiveHint,false)
 }
 for(const name of ['lab_research_review','lab_service_upsert','lab_service_dismiss']){
   assert.ok(!readerTools.some(x=>x.name===name),'reader must not see '+name)
   assert.ok(!commenterTools.some(x=>x.name===name),'commenter must not see '+name)
   const t=deskTools.find(x=>x.name===name)
   assert.ok(t,'writer/Vesper must discover '+name)
   assert.equal(t.annotations.readOnlyHint,false)
   assert.equal(t.annotations.destructiveHint,false)
 }
})

test('Open Research queue and mandatory Implementation Review workflow: Move Forward, Wait, and Stop (#296)',async()=>{
 await api('me')
 const desk=(await api('issue',{name:'rev-desk',role:'writer'})).key
 const eng=(await api('issue',{name:'rev-eng',role:'writer'})).key
 const reader=(await api('issue',{name:'rev-reader',role:'reader'})).key
 const commenter=(await api('issue',{name:'rev-commenter',role:'commenter'})).key

 // Create three research tickets + one linked implementation ticket.
 const {id:rForward}=await api('add',{kind:'research',state:'open',title:'Research Alpha API',note:'Evaluate Alpha API'},desk)
 const {id:rWait}=await api('add',{kind:'research',state:'open',title:'Research Beta Queue',note:'Evaluate Beta Queue'},desk)
 const {id:rStop}=await api('add',{kind:'research',state:'open',title:'Research Gamma Scraper',note:'Evaluate Gamma Scraper'},desk)
 const {id:implTicket}=await api('add',{kind:'roadmap',state:'open',title:'Implement Alpha API client',note:'Build Alpha integration'},desk)

 // Initially all 3 appear in Active Research.
 let q=JSON.parse((await mcp(desk,'lab_research_queue',{})).content[0].text)
 assert.equal(q.counts.active,3)
 assert.equal(q.counts.awaitingReview,0)
 assert.equal(q.counts.deferred,0)

 // Completing research marks resolved -> Awaiting Implementation Review; direct close via lab_status is BLOCKED!
 const resF=await api('status',{parent:rForward,state:'resolved',note:'Research complete'},eng)
 assert.equal(resF.code,200)
 const directClose=await api('status',{parent:rForward,state:'closed',note:'Trying to close without review',latest:resF.latest},desk)
 assert.equal(directClose.code,409)
 assert.match(directClose.error,/implementation review/i)

 await api('status',{parent:rWait,state:'resolved',note:'Research complete'},eng)
 await api('status',{parent:rStop,state:'resolved',note:'Research complete'},eng)

 q=JSON.parse((await mcp(desk,'lab_research_queue',{})).content[0].text)
 assert.equal(q.counts.active,0)
 assert.equal(q.counts.awaitingReview,3)

 // Role boundaries: reader & commenter cannot record review decisions; non-research ticket rejected.
 assert.equal((await api('research_review',{parent:rStop,decision:'stop',rationale:'No'},reader)).code,403)
 assert.equal((await api('research_review',{parent:rStop,decision:'stop',rationale:'No'},commenter)).code,403)
 assert.equal((await api('research_review',{parent:implTicket,decision:'stop',rationale:'Not research'},desk)).code,400)

 // Move Forward validation: requires linkedTickets (existing, non-self) + priority; rejects revisitDate.
 assert.equal((await api('research_review',{parent:rForward,decision:'move_forward',rationale:'Proceed'},desk)).code,400)
 assert.equal((await api('research_review',{parent:rForward,decision:'move_forward',rationale:'Proceed',linkedTickets:[rForward],priority:'high'},desk)).code,400)
 assert.equal((await api('research_review',{parent:rForward,decision:'move_forward',rationale:'Proceed',linkedTickets:[999999],priority:'high'},desk)).code,400)
 assert.equal((await api('research_review',{parent:rForward,decision:'move_forward',rationale:'Proceed',linkedTickets:[implTicket],priority:'high',revisitDate:'2027-01-15'},desk)).code,400)

 // Valid Move Forward closes research with linked ticket & priority + idempotent retry.
 const mfArgs={parent:rForward,decision:'move_forward',rationale:'Founder approved for Q1 build.',linkedTickets:[implTicket],priority:'high',latest:resF.latest,requestId:'mf-1',reportedModel:'Vesper'}
 const mfRpc=await mcp(desk,'lab_research_review',mfArgs)
 assert.ok(!mfRpc.isError,mfRpc.content[0].text)
 const mf=JSON.parse(mfRpc.content[0].text)
 assert.equal(mf.decision,'move_forward')
 assert.equal(mf.current,'closed')
 assert.deepEqual(mf.linkedTickets,[implTicket])
 assert.equal(mf.priority,'high')
 assert.equal(mf.actor,'rev-desk')

 const mfRetry=JSON.parse((await mcp(desk,'lab_research_review',mfArgs)).content[0].text)
 assert.equal(mfRetry.idempotent,true)
 assert.equal(mfRetry.id,mf.id)
 assert.equal((await api('research_review',{...mfArgs,decision:'stop'},desk)).code,409)

 // Wait requires valid YYYY-MM-DD revisitDate; keeps research visible (not closed) in Deferred bucket with overdue check.
 assert.equal((await api('research_review',{parent:rWait,decision:'wait',rationale:'Wait until Q2'},desk)).code,400)
 assert.equal((await api('research_review',{parent:rWait,decision:'wait',rationale:'Wait until Q2',revisitDate:'2026-02-30'},desk)).code,400)
 const waitRes=await api('research_review',{parent:rWait,decision:'wait',rationale:'Revisit after core data foundation strengthens.',revisitDate:'2020-01-01',requestId:'wait-1'},desk)
 assert.equal(waitRes.code,200)
 assert.equal(waitRes.current,'resolved')

 // Stop records rationale and closes research.
 const stopRes=await api('research_review',{parent:rStop,decision:'stop',rationale:'ToS prohibits commercial scraping.',requestId:'stop-1'},desk)
 assert.equal(stopRes.code,200)
 assert.equal(stopRes.current,'closed')

 // Queue reflects only rWait in Deferred (with overdue=true), while rForward and rStop are closed with history preserved.
 q=JSON.parse((await mcp(desk,'lab_research_queue',{})).content[0].text)
 assert.equal(q.counts.total,1)
 assert.equal(q.counts.deferred,1)
 assert.equal(q.counts.overdueRevisit,1)
 assert.equal(q.deferred[0].id,rWait)
 assert.equal(q.deferred[0].review.revisitDate,'2020-01-01')
 assert.equal(q.deferred[0].review.overdue,true)

 // Brief includes research counts.
 const brief=JSON.parse((await mcp(desk,'lab_brief',{})).content[0].text)
 assert.equal(brief.research.deferred,1)
 assert.equal(brief.research.overdueRevisit,1)

 // Reopening deferred research returns it to Active Research while preserving full thread history.
 const reopen=await api('status',{parent:rWait,state:'open',note:'Reopening for revisit'},desk)
 assert.equal(reopen.code,200)
 q=JSON.parse((await mcp(desk,'lab_research_queue',{})).content[0].text)
 assert.equal(q.counts.active,1)
 assert.equal(q.counts.deferred,0)
 assert.ok((await api('search',{thread:rWait})).items.length>=4)
})

test('Service Research Registry MCP round-trip, deduplication, lifecycle, and Unused Leads dismiss/restore (#241, #297, #298, #299, #300)',async()=>{
 await api('me')
 const vesper=(await api('issue',{name:'vesper-reg',role:'writer'})).key
 const steve=(await api('issue',{name:'steve-reg',role:'writer'})).key
 const reader=(await api('issue',{name:'reader-reg',role:'reader'})).key
 const commenter=(await api('issue',{name:'commenter-reg',role:'commenter'})).key

 // Seeded with all 23 canonical services from PR #36; default active view excludes rejected Rotten Tomatoes.
 const active=JSON.parse((await mcp(reader,'lab_service_search',{})).content[0].text)
 assert.equal(active.counts.all,23)
 assert.equal(active.counts.adopted,1)
 assert.equal(active.counts.inactive,1)
 assert.equal(active.counts.unusedLeads,21)
 assert.ok(!active.items.some(s=>s.id==='rottentomatoes-scraping'))

 // Inactive/rejected records remain searchable via explicit status or view=inactive.
 const rejected=JSON.parse((await mcp(reader,'lab_service_search',{status:'rejected'})).content[0].text)
 assert.equal(rejected.items.length,1)
 assert.equal(rejected.items[0].id,'rottentomatoes-scraping')

 // Writer permissions enforced: reader & commenter blocked on upsert & dismiss.
 const newSvc={
   id:'fred-api',name:'FRED API',url:'https://fred.stlouisfed.org/docs/api/fred/',category:'data-feed',
   capabilities:'US macro time series and economic indicators',freeTierLimits:'Free API key, 120 req/min',
   creditCardRequired:'no',potentialValue:'Macro series for Risk Monitor (#289)',status:'evaluated',
   tickets:[289],lastVerified:'2026-12-25',reverifyDays:180,requestId:'add-fred-1',reportedModel:'Vesper'
 }
 assert.equal((await api('service_upsert',newSvc,reader)).code,403)
 assert.equal((await api('service_upsert',newSvc,commenter)).code,403)
 assert.equal((await api('service_dismiss',{id:'freeai',action:'dismiss'},reader)).code,403)

 // Vesper creates new service via MCP; Steve reads it back; idempotent retry works; spoofed actor rejected.
 assert.equal((await api('service_upsert',{...newSvc,actor:'owner'},vesper)).code,400)
 const createdRpc=await mcp(vesper,'lab_service_upsert',newSvc)
 assert.ok(!createdRpc.isError,createdRpc.content[0].text)
 const created=JSON.parse(createdRpc.content[0].text)
 assert.equal(created.action,'created')
 assert.equal(created.service.createdBy,'vesper-reg')
 assert.equal(created.service.updatedBy,'vesper-reg')
 assert.equal(created.service.reportedModel,'Vesper')

 const retryCreated=JSON.parse((await mcp(vesper,'lab_service_upsert',newSvc)).content[0].text)
 assert.equal(retryCreated.idempotent,true)
 assert.equal(retryCreated.auditId,created.auditId)

 // Duplicate URL detection prevents duplicate rediscovery (even with www./trailing slash/utm params).
 const dupRpc=await mcp(steve,'lab_service_upsert',{...newSvc,id:'fred-duplicate',url:'https://www.fred.stlouisfed.org/docs/api/fred?utm_source=test',requestId:'dup-fred'})
 assert.equal(dupRpc.isError,true)
 assert.match(dupRpc.content[0].text,/Duplicate service detected.*"fred-api"/)

 // Updating preserves & merges source tickets and attribution.
 const updRpc=await mcp(steve,'lab_service_upsert',{id:'fred-api',tickets:[291],evidence:'Verified sample series endpoint',requestId:'upd-fred-1'})
 assert.ok(!updRpc.isError,updRpc.content[0].text)
 const upd=JSON.parse(updRpc.content[0].text)
 assert.deepEqual(upd.service.tickets,[289,291])
 assert.equal(upd.service.createdBy,'vesper-reg')
 assert.equal(upd.service.updatedBy,'steve-reg')

 // #299 Unused Leads queue: dismiss preserves history/actor/reason, removes from active queue, prevents resurfacing on upsert, and supports restore.
 const dismRpc=await mcp(vesper,'lab_service_dismiss',{id:'freeai',action:'dismiss',reason:'Duplicate of existing inference candidates',requestId:'dism-freeai-1'})
 assert.ok(!dismRpc.isError,dismRpc.content[0].text)
 const dism=JSON.parse(dismRpc.content[0].text)
 assert.equal(dism.service.dismissed,true)
 assert.equal(dism.service.dismissedBy,'vesper-reg')
 assert.equal(dism.service.dismissReason,'Duplicate of existing inference candidates')

 // Removed from active Unused Leads queue, visible in dismissed view.
 const leadsNow=JSON.parse((await mcp(steve,'lab_service_search',{view:'unused_leads'})).content[0].text)
 assert.ok(!leadsNow.items.some(s=>s.id==='freeai'))
 const dismissedView=JSON.parse((await mcp(steve,'lab_service_search',{view:'dismissed'})).content[0].text)
 assert.ok(dismissedView.items.some(s=>s.id==='freeai'))

 // Subsequent upsert of freeai MUST NOT resurface it into the active Unused Leads queue.
 const afterUpsert=JSON.parse((await mcp(steve,'lab_service_upsert',{id:'freeai',freeTierLimits:'Updated note',requestId:'upd-freeai-while-dismissed'})).content[0].text)
 assert.equal(afterUpsert.service.dismissed,true)
 assert.equal(afterUpsert.service.dismissedBy,'vesper-reg')

 // Duplicate URL rediscovery of a dismissed lead is also blocked.
 const dupDismissed=await mcp(steve,'lab_service_upsert',{...newSvc,id:'freeai-copy',url:'https://freeai.com',requestId:'dup-freeai'})
 assert.equal(dupDismissed.isError,true)
 assert.match(dupDismissed.content[0].text,/freeai.*dismissed/)

 // Adopted services cannot be dismissed from Unused Leads; must flag deterioration instead (#300).
 assert.equal((await api('service_dismiss',{id:'sec-edgar',action:'dismiss'},vesper)).code,409)
 const flagRpc=await mcp(vesper,'lab_service_upsert',{id:'sec-edgar',deteriorationFlag:true,deteriorationNote:'Rate limit tightened and increased 429s observed.',requestId:'flag-sec-1'})
 assert.ok(!flagRpc.isError,flagRpc.content[0].text)
 const flagged=JSON.parse(flagRpc.content[0].text)
 assert.equal(flagged.action,'flagged_deterioration')
 assert.equal(flagged.service.status,'adopted')
 assert.equal(flagged.service.deteriorationFlag,true)

 // Restore brings dismissed lead back to active Unused Leads queue while preserving audit history.
 const restRpc=await mcp(steve,'lab_service_dismiss',{id:'freeai',action:'restore',reason:'Re-evaluating for #239',requestId:'rest-freeai-1'})
 assert.ok(!restRpc.isError,restRpc.content[0].text)
 assert.equal(JSON.parse(restRpc.content[0].text).service.dismissed,false)
 const detail=JSON.parse((await mcp(reader,'lab_service_search',{id:'freeai'})).content[0].text)
 assert.ok(detail.audit.some(a=>a.action==='dismiss'&&a.actor==='vesper-reg'))
 assert.ok(detail.audit.some(a=>a.action==='restore'&&a.actor==='steve-reg'))

 // #300 Retire stale/failed lead (no hard delete), exclude from active view, allow reactivation after re-verification.
 assert.equal((await api('service_upsert',{id:'streamguide',status:'retired',rejectionRationale:'Too short'},vesper)).code,400)
 const retRpc=await mcp(vesper,'lab_service_upsert',{id:'streamguide',status:'retired',rejectionRationale:'Endpoint unavailable and docs stale during verification.',evidence:'HTTP 503 on 2026-12-25',requestId:'retire-sg-1'})
 assert.ok(!retRpc.isError,retRpc.content[0].text)
 assert.equal(JSON.parse(retRpc.content[0].text).action,'retired')

 const activeAfterRetire=JSON.parse((await mcp(reader,'lab_service_search',{view:'active'})).content[0].text)
 assert.ok(!activeAfterRetire.items.some(s=>s.id==='streamguide'))

 // Reactivation without fresh lastVerified fails; with fresh lastVerified succeeds.
 assert.equal((await api('service_upsert',{id:'streamguide',status:'candidate'},steve)).code,400)
 const reactRpc=await mcp(steve,'lab_service_upsert',{id:'streamguide',status:'evaluated',lastVerified:'2026-12-25',evidence:'Service restored with public JSON feed',requestId:'react-sg-1'})
 assert.ok(!reactRpc.isError,reactRpc.content[0].text)
 const react=JSON.parse(reactRpc.content[0].text)
 assert.equal(react.action,'reactivated')
 assert.equal(react.service.status,'evaluated')
 assert.equal(react.service.rejectionRationale,null)

 // Overdue re-verification detection based on reverifyDays.
 const staleRpc=await mcp(steve,'lab_service_upsert',{id:'val-town',lastVerified:'2020-01-01',reverifyDays:30,requestId:'stale-vt-1'})
 assert.ok(!staleRpc.isError,staleRpc.content[0].text)
 const overdue=JSON.parse((await mcp(reader,'lab_service_search',{view:'overdue'})).content[0].text)
 assert.ok(overdue.items.some(s=>s.id==='val-town'&&s.overdue===true))
})

import {readFile,writeFile} from 'node:fs/promises'
import {pathToFileURL} from 'node:url'

const day=86400000
const searches=['US political violence threats lawmakers','US government shutdown','Congress bipartisan bill passes','bipartisan agreement','threats against federal judges','US Congress gridlock funding']
const rules=[
 ['counter','Funding secured',/\b(?:averts?|averted|averting|avoids?|avoided|avoiding|ends?|ended|ending|prevents?|prevented|preventing)\b.{0,45}\bshutdown\b|\bshutdown\b.{0,25}\b(?:averted|avoided|ends|ended|prevented)\b/i,'A funding deal shows institutions can still resolve a standoff.'],
 ['counter','Cross-party action',/\bbipartisan\b/i,'Lawmakers working across party lines can still reach decisions.'],
 ['support','Threats to public officials',/death threats?|kill list|threats? (?:against|to)|threaten(?:s|ed|ing)? to kill|bomb threat/i,'Intimidation can interfere with independent public decisions.'],
 ['support','Funding pressure',/shutdown (?:deadline|looms|threat|risk|begins|enters|continues)|(?:government|funding) (?:stalemate|deadlock|impasse)|(?:funding|spending) (?:bill|deal) (?:fails|stalls)|gridlock/i,'An unresolved funding deadline or impasse puts pressure on routine government operations.']
]
export function classify(title){
 if(/to avert|to avoid|to prevent|opinion:|[|] opinion|editorial:|[?]|fact check|poll finds|poll shows|vows|poised to|could avert|aims to|tries to|push to|hopes to|fails? to (?:avert|avoid)|may avert|no (?:deal|agreement|threat)|false threat|hoax/i.test(title))return
 for(const [side,signal,re,reason] of rules){
   if(!re.test(title))continue
   if(signal==='Cross-party action'&&(!/pass(?:es|ed)?|announces?|reach(?:es|ed)?|signs?|approves?|clears?|adopts?/i.test(title)||!/bill|legislation|agreement|deal/i.test(title)||/fail|reject|block|stall|oppos|refus|veto|seeks?|unlikely/i.test(title)))continue
   if(signal==='Threats to public officials'&&!/judges?|lawmakers?|senator|congress|election workers?|representative|justice[s]?|officials?|governor|ilhan omar|\brep\.|\bsen\./i.test(title))continue
   if(signal==='Funding pressure'&&/avert|avoid|resolv|ending|approves?|passes|eases|lifts|prevents/i.test(title))continue
   return {side,signal,reason}
 }
}
export function select(rows,now){
 const candidates=[]
 for(const x of rows){
   if(typeof x?.title!=='string'||typeof x.source!=='string'||!x.source.trim()||!x.title.trim()||typeof x.url!=='string')continue
   const time=Date.parse(x.date)
   if(!Number.isFinite(time)||time>now||now-time>14*day)continue
   let url
   try{url=new URL(x.url)}catch{continue}
   if(url.protocol!=='https:'||url.username||url.password||url.href.length>1800)continue
   const title=x.title.trim().replace(/\s+/g,' ')
   if(title.length>300)continue
   const match=classify(title)
   if(match)candidates.push({...match,title,publisher:x.source.trim().slice(0,100),url:url.href,published:new Date(time).toISOString()})
 }
 const out=[],used=new Set()
 for(const item of candidates.sort((a,b)=>b.published.localeCompare(a.published)||a.title.localeCompare(b.title))){
   const keys=[item.url,item.title.toLowerCase(),item.side+item.publisher.toLowerCase(),item.signal]
   if(keys.some(k=>used.has(k)))continue
   out.push(item)
   keys.forEach(k=>used.add(k))
 }
 return out
}
export function snapshot(previous,rows,feeds,now){
 const evidence=select(rows,now)
 if(!feeds||!evidence.length)throw Error('No qualifying headlines. Retaining the last snapshot.')
 const at=new Date(now).toISOString()
 const count=side=>evidence.filter(x=>x.side===side).length
 const reading={at,support:count('support'),counter:count('counter'),signals:evidence.map(x=>x.signal).sort(),feeds}
 const old=previous?.evidence||[]
 const added=evidence.filter(x=>!old.some(o=>o.url===x.url)).map(x=>x.url)
 const removed=old.filter(o=>!evidence.some(x=>x.url===o.url)).map(o=>o.url)
 return {schema:1,at,feeds,total:searches.length,evidence,
   change:previous?{since:previous.at,added,removed}:null,
   history:[reading,...(previous?.history||[])].filter(x=>now-Date.parse(x.at)<30*day).slice(0,120)}
}
async function refresh(){
 const path='apocalypse.json'
 let old
 try{old=JSON.parse(await readFile(path,'utf8'))}catch(e){if(e.code!=='ENOENT')throw e}
 const settled=await Promise.allSettled(searches.map(async q=>{
   const url='https://rblvnt-news.nvk8bvbqk5.chatgpt.site/api/news?q='+encodeURIComponent(q)
   const response=await fetch(url,{signal:AbortSignal.timeout(35000)})
   if(!response.ok)throw Error('HTTP '+response.status)
   const {stories}=await response.json()
   if(!Array.isArray(stories)||!stories.length)throw Error('Empty result')
   return stories
 }))
 const feeds=settled.filter(x=>x.status==='fulfilled')
 console.log('Feed results',settled.map(x=>x.value?.length??x.reason.message))
 const data=snapshot(old,feeds.flatMap(x=>x.value),feeds.length,Date.now())
 await writeFile(path,JSON.stringify(data,null,2)+'\n')
 console.log(data.history[0])
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await refresh()

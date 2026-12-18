import test from 'node:test'
import assert from 'node:assert/strict'
import {classify,select,snapshot} from './refresh.mjs'
test('distinguish standoffs, outcomes and plans',()=>{
 assert.equal(classify('Congress approves 3-month funding patch, ending shutdown threat').side,'counter')
 assert.equal(classify('US Congress averts government shutdown').side,'counter')
 assert.equal(classify('Senate faces shutdown deadline').side,'support')
 assert.equal(classify('Senate poised to avert shutdown'),undefined)
 assert.equal(classify('Senate passes bipartisan farm bill').side,'counter')
 assert.equal(classify('Threats against federal judges rise').side,'support')
})
test('deduplication, safe links, age, retention and changes',()=>{
 const now=Date.now(),x={title:'Senate faces shutdown deadline',url:'https://example.org/a',source:'A',date:new Date(now).toISOString()}
 assert.equal(select([x,x,{...x,url:'https://example.org/b',source:'B'}],now).length,1)
 assert.equal(select([{...x,url:'javascript:bad'},{...x,date:'2000-01-01'}],now).length,0)
 assert.throws(()=>snapshot(null,[],0,now))
 const first=snapshot(null,[x],1,now)
 const next=snapshot(first,[{...x,url:'https://example.org/c'}],1,now+1000)
 assert.deepEqual(next.change.removed,[x.url])
 assert.equal(next.history.length,2)
})

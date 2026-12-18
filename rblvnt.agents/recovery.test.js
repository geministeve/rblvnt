import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import test from 'node:test'

function setup(){
  const db=new DatabaseSync(':memory:')
  const sql=readFileSync('recovery.sql','utf8')
  db.exec(sql)
  db.exec(sql)
  const day='2026-12-18'
  const add=(ref,kind,cents=null,sats=null,d=day)=>db.prepare(
    'INSERT INTO recovery_entries(ref,kind,usd_cents,sats,entry_day) VALUES(?,?,?,?,?)'
  ).run(ref,kind,cents,sats,d)
  const read=()=>db.prepare("SELECT * FROM recovery_monthly WHERE month='2026-12'").get()
  const review=()=>db.exec("INSERT OR REPLACE INTO recovery_entries(ref,entry_day,kind) VALUES('review-cost','2026-12-18','cost_review'),('review-tip','2026-12-18','tip_review')")
  return {db,add,read,review}
}
test('unknown, reviewed zero and unvalued receipts are distinct',()=>{
  const {db,add,read,review}=setup()
  const empty=db.prepare('SELECT * FROM recovery_monthly').get()
  assert.equal(empty.status,'review pending')
  assert.equal(empty.tip_sats,null)
  assert.equal(empty.cost_cents,null)
  review()
  assert.equal(read().status,'no costs')
  assert.equal(read().recovery_pct,null)
  assert.equal(read().net_cents,0)
  add('one','tip',null,125)
  review()
  assert.equal(read().tip_sats,125)
  assert.equal(read().tip_cents,null)
  assert.equal(read().status,'valuation pending')
  assert.equal(read().net_cents,null)
})
test('only matched, current reviews yield a recovery ratio',()=>{
  const {add,read,review}=setup()
  add('domain','cost',300)
  add('strike-1','tip',100,500)
  add('other','cost',900,null,'2026-11-30')
  add('cost-check','cost_review')
  add('tip-check','tip_review',null,null,'2026-12-17')
  assert.equal(read().recovery_pct,null)
  review()
  assert.equal(read().recovery_pct,33.33)
  assert.equal(read().net_cents,-200)
  assert.equal(read().status,'shortfall')
  add('strike-2','tip',350,1750)
  assert.equal(read().recovery_pct,null)
  review()
  assert.equal(read().status,'covered')
  assert.equal(read().recovery_pct,150)
  assert.equal(read().net_cents,150)
  add('late','cost',50,null,'2026-12-19')
  review()
  assert.equal(read().net_cents,null)
})
test('reject duplicate references, impossible dates and invalid units',()=>{
  const {add}=setup()
  add('one','tip',100,500)
  assert.throws(()=>add('one','tip',100,500))
  for(const args of [['tip',0,0],['cost',1.1],['cost',null],['cost',-1],['cost',100,1],['tip',1,2,'2026-02-30'],['click',1]])
    assert.throws(()=>add('bad',...args))
})

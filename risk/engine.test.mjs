import test from 'node:test';
import assert from 'node:assert/strict';
import {calculate,INDICATORS,PUBLIC_INDICATORS,MARKET_KEYS,GOV,parseMarketCSV,template,THRUST_ETFS,calculateRecoveryThrust} from './engine.mjs';
const allKeys=[...new Set([...INDICATORS,...PUBLIC_INDICATORS].flatMap(i=>i.keys))];
function synthetic(n=850){ // ONLY unit-test fixture; never written to a production snapshot.
 const dates=[];for(let d=new Date('2020-01-01');dates.length<n;d.setUTCDate(d.getUTCDate()+1)){if(d.getUTCDay()%6)dates.push(d.toISOString().slice(0,10));}
 const data=Object.fromEntries(allKeys.map((k,j)=>[k,Object.fromEntries(dates.map((d,i)=>[d,100+j*10+Math.sin(i*(0.022+j*0.001))*8+Math.cos(i*.19+j)*3+i*.02]).filter(([d])=>!k.startsWith('COT_')||new Date(d).getUTCDay()===2))]));
 const pub=Object.fromEntries(Object.entries(data).filter(([k])=>!MARKET_KEYS.includes(k))),market=Object.fromEntries(Object.entries(data).filter(([k])=>MARKET_KEYS.includes(k)));
 return {dates,pub,market};
}
test('27 unique inputs in six pillars: 15 legacy public and 12 alternatives',()=>{assert.equal(INDICATORS.length,27);assert.equal(new Set(INDICATORS.map(i=>i.id)).size,27);assert.equal(new Set(INDICATORS.map(i=>i.pillar)).size,6);assert.equal(INDICATORS.filter(i=>!i.market).length,15);assert.equal(Object.keys(GOV).length,12);assert.equal(PUBLIC_INDICATORS.length,27);assert.equal(PUBLIC_INDICATORS.filter(i=>i.proxy).length,12);assert.ok(PUBLIC_INDICATORS.every(i=>!i.market));});
test('public alternative panel scores 27 but never claims panic or recovery',()=>{const {pub}=synthetic();const s=calculate(pub,{today:'2026-01-01'});assert.equal(s.latest.available,27);assert.equal(s.latest.complete,true);assert.equal(s.mode,'public alternatives');assert.equal(s.latest.panic,null);assert.equal(s.latest.recovery,null);assert.equal(s.thrust.status,'import');assert.equal(s.thrust.recovery,null);assert.ok(Number.isFinite(s.latest.composite));assert.ok(Number.isFinite(s.latest.riskScore));assert.equal(s.latest.riskZ,null);});
test('full local data gives 27 scores, both breadth windows and history',()=>{const {pub,market}=synthetic();const s=calculate(pub,{privateSeries:market,today:'2026-01-01'});assert.equal(s.latest.available,27);assert.equal(s.latest.evaluated,27);assert.equal(s.latest.evaluated5,27);assert.equal(s.latest.complete,true);assert.equal(typeof s.latest.panic,'boolean');assert.equal(typeof s.latest.recovery,'boolean');assert.ok(s.history.length>500);});
test('no look-ahead and missing import is excluded',()=>{const {pub,market,dates}=synthetic();const a=calculate(pub,{privateSeries:market,today:dates[700]});for(const x of Object.values(pub))for(const d of dates.slice(700))x[d]=9999;const b=calculate(pub,{privateSeries:market,today:dates[700]});assert.deepEqual(a.latest,b.latest);delete market.KRE;const c=calculate(pub,{privateSeries:market,today:dates[700]});assert.equal(c.latest.available,26);assert.equal(c.latest.recovery,null);});
test('OFR date limits all inputs and stale source excluded',()=>{const {pub,market,dates}=synthetic();for(const d of dates.slice(-20))delete pub.OFR_CREDIT[d];let a=calculate(pub,{privateSeries:market,today:'2026-01-01'});assert.equal(a.asOf,dates.at(-21));for(const d of dates.slice(-60))delete pub.DCPF3M[d];a=calculate(pub,{privateSeries:market,today:'2026-01-01'});assert.equal(a.latest.indicators.find(x=>x.id==='cp_spread').score,null);});
test('CSV import validates columns dates and values',()=>{assert.ok(template().startsWith('Date,'));assert.deepEqual(parseMarketCSV('Date,SPY,VIX\n2024-01-02,200,20\n2024-01-03,201,.'),{SPY:{'2024-01-02':200,'2024-01-03':201},VIX:{'2024-01-02':20}});for(const s of ['Date,UNKNOWN\n2024-01-02,2','Date,SPY\n2024-02-31,2','Date,SPY\n2024-01-02,-2','Date,SPY\n2024-01-02,2\n2024-01-02,3'])assert.throws(()=>parseMarketCSV(s));});

test('public inputs cannot see future CFTC report data and reject stale position series',()=>{
 const {pub,dates}=synthetic();const today=dates[700],a=calculate(pub,{today});
 const latest=a.latest.indicators.find(x=>x.id==='bitcoin');
 assert.ok(Number.isFinite(latest.score));
 assert.ok(Date.parse(a.asOf)-Date.parse(latest.sourceDates.COT_BTC)>=7*86400000);
 for(const d of Object.keys(pub.COT_BTC))if(Date.parse(a.asOf)-Date.parse(d)<7*86400000)pub.COT_BTC[d]=9999;
 const b=calculate(pub,{today});assert.deepEqual(a.latest,b.latest);
 for(const d of Object.keys(pub.COT_BTC))if(d>=dates[660])delete pub.COT_BTC[d];
 const c=calculate(pub,{today});assert.equal(c.latest.indicators.find(x=>x.id==='bitcoin').score,null);
 assert.ok(c.latest.available<27);
});
test('missing alternative does not change local price history or claim coverage',()=>{
 const {pub,market}=synthetic();const a=calculate(pub,{privateSeries:market,today:'2026-01-01'});
 delete pub.COT_BTC;const b=calculate(pub,{privateSeries:market,today:'2026-01-01'});
 assert.deepEqual(a.latest,b.latest);
 const c=calculate(pub,{today:'2026-01-01'});assert.equal(c.latest.available,26);assert.equal(c.latest.complete,false);
});

function thrustFixture(n=80){
 const dates=[];for(let d=new Date('2020-01-01');dates.length<n;d.setUTCDate(d.getUTCDate()+1)){if(d.getUTCDay()%6)dates.push(d.toISOString().slice(0,10));}
 const winners=new Set(['BKLN','LQD','KRE','RSP','IWM','SPHB','XLF','XLY','XLI']);
 // All seven votes fall for 35 sessions, then rise strongly.
 let price=100;
 const market=Object.fromEntries(THRUST_ETFS.map(k=>[k,{}]));
 dates.forEach((date,i)=>{price*=i<36?0.99:1.01;for(const k of THRUST_ETFS)market[k][date]=winners.has(k)?price:100;});
 return {dates,market};
}
test('15 ETF thrust is independent, crosses within ten sessions, and does not repeat while above',()=>{
 const {market,dates}=thrustFixture();const r=calculateRecoveryThrust(market,{today:'2026-01-01'});
 assert.equal(THRUST_ETFS.length,15);assert.equal(r.history[29].status,'warming');assert.equal(r.history[30].status,'ready');
 const signals=r.history.filter(x=>x.recovery===true);assert.equal(signals.length,1);
 assert.ok(signals[0].ema>0.615&&signals[0].washoutAge<=10);assert.equal(r.lastSignal,signals[0].date);assert.equal(r.recovery,false);
 const early=calculateRecoveryThrust(market,{today:dates[40]});
 assert.deepEqual(early.history,r.history.slice(0,40)); 
});
test('missing ETF close cannot produce a signal; warm-up restarts',()=>{
 const {market,dates}=thrustFixture();delete market.XLP[dates[38]];
 const r=calculateRecoveryThrust(market,{today:'2026-01-01'});assert.equal(r.history[38].status,'missing');assert.deepEqual(r.history[38].missing,['XLP']);
 assert.equal(r.history[39].status,'warming');assert.equal(r.history[67].recovery,null);assert.equal(r.history.some(x=>x.recovery===true),false);
 delete market.SPY;assert.equal(calculateRecoveryThrust(market,{today:'2026-01-01'}).status,'missing');
});
test('the ETF clock is independent of the delayed risk panel and no feed is fabricated',()=>{
 const {market,dates}=thrustFixture();const pub={DGS2:Object.fromEntries(dates.slice(0,45).map(d=>[d,1])),OFR_CREDIT:Object.fromEntries(dates.slice(0,39).map(d=>[d,1]))};
 const a=calculate(pub,{privateSeries:market,today:'2026-01-01'});assert.equal(a.asOf,dates[38]);assert.equal(a.thrust.date,dates.at(-1));assert.equal(a.thrust.status,'ready');assert.ok(a.thrust.lastSignal);
 const b=calculate(pub,{today:'2026-01-01'});assert.equal(b.thrust.status,'import');assert.equal(b.thrust.ema,null);assert.equal(b.thrust.lastSignal,null);
});

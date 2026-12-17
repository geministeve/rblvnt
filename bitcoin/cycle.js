'use strict';
const endpoint = 'https://bitview.space/api/series/bulk?series=date,price,nupl,mvrv_z,lth_sopr_24h,age_6m_to_9m_realized_cap,age_9m_to_1y_realized_cap,age_1y_to_18m_realized_cap,age_18m_to_2y_realized_cap,age_2y_to_3y_realized_cap,age_1d_to_1w_realized_cap,age_1w_to_1m_realized_cap,age_1m_to_2m_realized_cap,age_2m_to_3m_realized_cap&index=day1&start=-720';
const day = 86400000;
const iso = t => new Date(t).toISOString().slice(0,10);
const usd = n => n.toLocaleString('en-US',{style:'currency',currency:'USD',maximumFractionDigits:0});
const percent = n => Math.abs(n*100).toFixed(1)+'%';
const root = document.querySelector('.view0');
const el = selector => root.querySelector(selector);
const set = (selector,value) => el(selector).textContent=value;

function calculate(series) {
  if (!Array.isArray(series) || series.length!==14 || series.some(s=>s.start!==series[0].start || s.index!=='day1'|| !Array.isArray(s.data)||s.data.length!==series[0].data.length)) throw Error('Mismatched series');
  const [dates,prices,nupl,zscore,sopr,...bands]=series.map(s=>s.data);
  const end=dates.findLastIndex(d=>d<iso(Date.now()));
  const date=dates[end];
  const stamp=Date.parse(date);
  if(end<530 || !Number.isFinite(stamp) || date!==iso(stamp) || date<el('time').dateTime) throw Error('Incomplete history');
  for(let i=end-530;i<=end;i++){
    if(dates[i]!==iso(stamp-(end-i)*day) || !Number.isFinite(prices[i]) || prices[i]<=0) throw Error('Missing daily price');
  }
  const caps=bands.map(a=>a[end]);
  const spent=sopr.slice(end-29,end+1);
  if(![nupl[end],zscore[end],...spent,...caps].every(Number.isFinite)||caps.some(n=>n<=0)||spent.some(n=>n<=0)) throw Error('Missing on-chain data');
  const sum=a=>a.reduce((x,y)=>x+y,0);
  const ratio=sum(caps.slice(0,5))/sum(caps.slice(5));
  const prev=bands.map(a=>a[end-1]);
  const prevRatio=prev.every(v=>Number.isFinite(v)&&v>0)?sum(prev.slice(0,5))/sum(prev.slice(5)):null;
  const prior={price:prices[end-1],signals:[nupl[end-1],zscore[end-1],prevRatio,sopr[end-1]]};
  const history=[];
  for(let i=end-180;i<=end;i++){
    const avg=n=>sum(prices.slice(i-n+1,i+1))/n;
    const fast=avg(111),slow=2*avg(350);
    history.push({date:dates[i],fast,slow,gap:fast/slow-1});
  }
  return {date,prior,price:prices[end],n:nupl[end],z:zscore[end],r:ratio,s:spent.at(-1),dip:spent.slice(0,-1).some(v=>v<1),history};
}

function reading(node,value,previous,digits,period=''){
  const format=n=>digits===0?usd(n):n.toFixed(digits);
  node.textContent=format(value);
  if(!Number.isFinite(previous))return;
  const diff=value-previous, magnitude=Math.abs(diff);
  let amount=format(magnitude);
  if(diff!==0 && amount===format(0))amount=digits===0?'$'+magnitude.toFixed(2):magnitude.toPrecision(1);
  const delta=document.createElement('span');
  delta.className='daily-delta';
  const label=(diff>0?'+':diff<0?'−':'')+amount;
  delta.textContent=label+period;
  delta.title='Change since the previous UTC close ('+format(previous)+')';
  delta.setAttribute('aria-label',label+' since the previous UTC close');
  node.append(delta);
}

function render({date,price,n,z,r,s,dip,history,prior}){
  comparedDate=prior?date:null;
  const {fast,slow,gap}=history.at(-1);
  const crossed=gap>0 && history.at(-2).gap<=0;
  const warnings=Number(n>.75)+Number(z>=6)+Number(gap>0);
  const recovery=n>=0&&n<=.5&&z<=2&&r>=4.5&&s>1&&dip;
  const low=n<0&&z<=2;
  const phase=warnings>=2?3:low?0:recovery?1:n>=.5&&z>2?2:-1;
  const color=['#84bdff','#65dfbb','#ffb65d','#ff8478'][phase]||'#d0d7da';
  root.style.setProperty('--tone',color);
  el('time').dateTime=date;
  set('time',new Date(date).toLocaleDateString('en-US',{timeZone:'UTC',month:'short',day:'numeric',year:'numeric'})+' UTC');
  reading(el('.price'),price,prior?.price,0,' 1d');
  set('h2',['Accumulation','Early recovery','Expansion','Peak risk'][phase]||'Mixed signals');
  set('article>p',[
    'Holders are underwater overall. '+(s<1?'Older coins are moving at a loss.':'Older coins are moving at or above cost.')+(r>=4.5?' The patience ratio supports accumulation.':' The patience ratio is still below 4.5.'),
    'Valuation is modest, older coins dominate the ratio and long-term holders have moved back into profit after losses within the last month.',
    'Both valuation measures are elevated. Fewer than two of the three peak warnings are active.',
    warnings+' of 3 warnings are active. '+[n>.75?'NUPL exceeds 0.75.':'',z>=6?'MVRV Z reached 6.':'',gap>0?'Pi is above its threshold.':''].join(' ')
  ][phase]||'The readings do not agree on a phase. '+(warnings?'One peak warning is active.':'No peak warnings are active.'));
  const t=[.13,.36,.61,.86][phase]||0;
  const x=12+616*t,y=92+66*Math.cos((t-.13)*Math.PI*1.37);
  const line=el('.chart path[stroke-dasharray]');
  line.setAttribute('d','M'+x+' 10V184');
  line.setAttribute('stroke',color);
  line.style.display=phase<0?'none':'';
  el('.chart svg').querySelectorAll(':scope > circle').forEach(c=>{
    c.style.display=line.style.display;
    c.setAttribute('cx',x);c.setAttribute('cy',y);c.setAttribute('fill',color);
  });
  [...el('.axis').children].forEach((c,i)=>{c.style.color=i===phase?color:'var(--m)';c.style.fontWeight=i===phase?'bold':'normal'});
  const labels=[n<0?'Net loss':n<.25?'Modest gains':n<.5?'Optimism / anxiety':n>.75?'Euphoria':'Belief',
    z<0?'Below cost basis':z<=2?'Fair value':z>=6?'Overheated':'Elevated',
    r>=4.5?'High conviction':r>=1?'Below 4.5 trigger':'Younger coins lead',
    s<1?'Spent at a loss':s===1?'Break-even':dip?'Back above 1':'Spent at a profit'];
  const notes=[
    'Net paper '+(n<0?'losses':'gains')+' equal '+percent(n)+' of market value.',
    'Market value is '+Math.abs(z).toFixed(2)+' standard deviations '+(z<0?'below':'above')+' realized value.',
    'The older group holds '+r.toFixed(2)+' times the realized value of the younger group.',
    'Coins spent over the day were worth '+percent(s-1)+(s<1?' less':' more')+' than at their previous transfer, in aggregate.'
  ];
  [...el('.grid').children].forEach((card,i)=>{
    const v=[n,z,r,s][i],lo=[-.25,-1,0,0][i],hi=[1,9,8,2][i];
    reading(card.querySelector('em'),v,prior?.signals[i],[3,2,2,3][i]);
    card.querySelector('.status').textContent=labels[i];
    card.querySelector('.reading').textContent=notes[i]+(v<lo||v>hi?' The marker is at the edge of the scale.':'');
    card.querySelector('.bar').style.setProperty('--x',Math.max(0,Math.min(100,100*(v-lo)/(hi-lo)))+'%');
  });
  const change=Math.abs(gap)-Math.abs(history.at(-8).gap);
  set('.pi summary b',crossed?'Crossed today':gap>0?'Above threshold':gap>=-.1?'Approaching':'Below threshold');
  set('.trend',percent(gap)+(gap>0?' above':' below')+' · '+(Math.abs(change)<.0001?'Steady':change<0?'Converging':'Diverging')+' over 7 days');
  reading(el('.fast'),fast,history.at(-2).fast,0);
  reading(el('.slow'),slow,history.at(-2).slow,0);
  const values=history.flatMap(v=>[v.fast,v.slow]);
  const min=Math.min(...values),max=Math.max(...values);
  for(const key of ['fast','slow']){
    el('#'+key).setAttribute('points',history.map((v,i)=>[i*5,(95-85*(v[key]-min)/(max-min||1)).toFixed(2)].join(',')).join(' '));
  }
  set('.range',history[0].date+'  —  '+date);
  const last=history.findLast((v,i)=>i>0&&v.gap>0&&history[i-1].gap<=0);
  set('.cross',last?'Last visible crossover · '+last.date:'No upward cross in 180 days');
}
const key='rblvnt-btc-v1';
const status=document.querySelector('#status');
function nextCloseLabel(now){
  const close=new Date(now);
  close.setUTCHours(24,0,0,0);
  const options={hour:'numeric',timeZoneName:'short'};
  if(close.getMinutes())options.minute='2-digit';
  return 'Daily close · Next update ~'+close.toLocaleTimeString('en-US',options);
}
let busy=false,checkTimer,comparedDate;
function scheduleCheck(){
  const now=Date.now();
  clearTimeout(checkTimer);
  checkTimer=setTimeout(()=>{if(!document.hidden)update()},Math.min(3600000,day-now%day));
}
async function update(){
  if(busy)return;
  busy=true;
  const yesterday=iso(Date.now()-day);
  const message=()=>el('time').dateTime===iso(Date.now()-day)?nextCloseLabel(Date.now()):'Awaiting new data…';
  try{
    try{
      const saved=JSON.parse(localStorage.getItem(key));
      if(saved && saved.date>=el('time').dateTime && saved.date<iso(Date.now()))render(saved);
    }catch{}
    if(el('time').dateTime===yesterday && comparedDate===yesterday){status.textContent=message();return}
    status.textContent='Checking data…';
    const response=await fetch(endpoint,{signal:AbortSignal.timeout(18000),cache:'no-store',referrerPolicy:'no-referrer'});
    if(!response.ok)throw Error('Feed unavailable');
    const snapshot=calculate(await response.json());
    render(snapshot);
    try{localStorage.setItem(key,JSON.stringify(snapshot))}catch{}
    status.textContent=message();
  }catch{status.textContent=el('time').dateTime===yesterday?message():'Refresh failed · saved data'}
  finally{busy=false;scheduleCheck()}
}
update();

document.addEventListener('visibilitychange',()=>{if(!document.hidden)update()});

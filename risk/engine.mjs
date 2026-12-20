// RBLVNT Risk Monitor v0.2 — independent, experimental research, not Visser's exact model.
export const PILLARS=['Credit','Equity volatility','Dispersion & correlation','Rates & macro','Factors & breadth','Cross-asset'];
export const GOV={
  DGS2:'2-year Treasury yield', DGS10:'10-year Treasury yield', DGS3MO:'3-month Treasury yield',
  DFII5:'5-year TIPS real yield', T10YIE:'10-year breakeven inflation',
  DCPF3M:'90-day AA financial commercial paper', SOFR:'Secured overnight financing rate',
  EFFR:'Effective federal funds rate', DTWEXBGS:'Broad trade-weighted US dollar',
  DEXMXUS:'Mexican peso per USD', DEXBZUS:'Brazilian real per USD', DEXSFUS:'South African rand per USD'
};
const ofr='https://www.financialresearch.gov/financial-stress-index/';
const fxPages={DEXMXUS:'mx',DEXBZUS:'bz',DEXSFUS:'sf'};
const fred=k=>fxPages[k]?'https://www.federalreserve.gov/Releases/H10/hist/dat00_'+fxPages[k]+'.htm':['DGS2','DGS10','DGS3MO'].includes(k)?'https://home.treasury.gov/resource-center/data-chart-center/interest-rates/TextView?type=daily_treasury_yield_curve':k==='DFII5'?'https://home.treasury.gov/resource-center/data-chart-center/interest-rates/TextView?type=daily_treasury_real_yield_curve':k==='SOFR'||k==='EFFR'?'https://www.newyorkfed.org/markets/reference-rates/'+k.toLowerCase():k==='T10YIE'?'https://fred.stlouisfed.org/series/T10YIE':'https://fred.stlouisfed.org/series/'+k;
const publicSources={
 RIFSPPNA2P2D07NB:'https://fred.stlouisfed.org/series/RIFSPPNA2P2D07NB',
 RIFSPPNAAD07NB:'https://fred.stlouisfed.org/series/RIFSPPNAAD07NB'
};
const cot='https://publicreporting.cftc.gov/Commitments-of-Traders/TFF-Futures-Only/gpe5-46if';
const quote=k=>'https://finance.yahoo.com/quote/'+encodeURIComponent(k)+'/history/';
const entry=(id,pillar,name,keys,form,sign,description,market=false,visser=false)=>({id,pillar,name,keys,form,sign,description,market,visser,sources:keys.map(k=>({key:k,url:k.startsWith('OFR_')?ofr:GOV[k]?fred(k):publicSources[k]|| (k.startsWith('COT_')?cot:quote(k))}))});
export const INDICATORS=[
 entry('credit_stress',0,'Credit stress',['OFR_CREDIT'],'level',-1,'OFR credit contribution; lower stress is risk-on.'),
 entry('funding_stress',0,'Funding stress',['OFR_FUNDING'],'level',-1,'OFR funding contribution; lower stress is risk-on.'),
 entry('cp_spread',0,'Financial paper / Treasury spread',['DCPF3M','DGS3MO'],'spread',-1,'90-day AA financial commercial paper discount rate minus 3-month Treasury constant-maturity yield; approximate funding spread (different quote conventions).'),
 entry('loans',0,'Leveraged loans / T-bills',['BKLN','BIL'],'ratio',1,'Adjusted-close ratio. Visser mentions the relationship; these ETFs are our substitutions.',true,true),
 entry('investment_grade',0,'Investment grade / Treasuries',['LQD','IEF'],'ratio',1,'Adjusted-close ratio; duration mismatch is a limitation.',true,true),
 entry('ofr_vol',1,'Global volatility stress',['OFR_VOLATILITY'],'level',-1,'OFR volatility contribution; lower is risk-on.'),
 entry('vix',1,'US implied volatility',['VIX'],'level',-1,'VIX closing index; lower is risk-on.',true),
 entry('vol_curve',1,'Volatility term structure',['VIX','VIX3M'],'ratio',-1,'VIX relative to 3-month implied volatility; backwardation is stress.',true),
 entry('realized_vol',1,'US realized volatility',['SPY'],'vol',-1,'20-session daily log-return standard deviation, annualized.',true),
 entry('fx_dispersion',2,'EM currency dispersion (proxy)',['DEXMXUS','DEXBZUS','DEXSFUS'],'fxdisp',-1,'Cross-sectional dispersion of 20-session currency returns versus USD; not stock dispersion. Higher treated as stress.'),
 entry('regional_dispersion',2,'Regional stress dispersion (proxy)',['OFR_US','OFR_AE','OFR_EM'],'disp',-1,'Cross-sectional standard deviation of OFR regional contributions; higher divergence treated as stress, not stock dispersion.'),
 entry('sector_dispersion',2,'Sector return dispersion',['XLF','XLY','XLI','XLU','XLP'],'retDisp',-1,'Dispersion of 20-session sector ETF log returns; high dispersion treated as stress (heuristic).',true),
 entry('sector_corr',2,'Sector correlation',['XLF','XLY','XLI','XLU','XLP'],'corr',-1,'Mean pairwise correlation of sector ETF daily log returns over 20 sessions; high correlation treated as stress.',true),
 entry('real_yield',3,'5-year real yield',['DFII5'],'level',-1,'Lower real yield treated as less restrictive, not a universal risk-on rule.'),
 entry('curve',3,'Treasury curve (10y–2y)',['DGS10','DGS2'],'spread',1,'Steeper curve treated as supportive; recession-driven steepening is a confounder.'),
 entry('breakeven',3,'10-year breakeven inflation',['T10YIE'],'level',1,'Nominal 10-year Treasury yield minus 10-year real yield. Rising breakevens treated as reflation; inflation shocks can reverse this relationship.'),
 entry('repo_spread',3,'Repo / Fed funds spread',['SOFR','EFFR'],'spread',-1,'SOFR minus effective federal funds rate; wider spread treated as funding stress.'),
 entry('short_yield',3,'2-year Treasury yield',['DGS2'],'level',-1,'Lower yield treated as easier conditions; recession risk is a confounder.'),
 entry('equity_stress',4,'Equity valuation stress (proxy)',['OFR_EQUITY'],'level',-1,'OFR equity valuation contribution; not actual equity breadth.'),
 entry('banks',4,'Regional banks / market',['KRE','SPY'],'ratio',1,'Adjusted-close ratio; Visser mentions this relationship.',true,true),
 entry('equal_weight',4,'Equal-weight / cap-weight US stocks',['RSP','SPY'],'ratio',1,'Adjusted-close ratio as a breadth proxy.',true),
 entry('small_caps',4,'Small caps / large caps',['IWM','SPY'],'ratio',1,'Adjusted-close ratio.',true),
 entry('beta',4,'High beta / low volatility',['SPHB','SPLV'],'ratio',1,'Adjusted-close ratio as a risk-seeking factor proxy.',true),
 entry('dollar',5,'Broad US dollar',['DTWEXBGS'],'level',-1,'Fed broad dollar index; lower dollar treated as risk-on. Visser mentions dollar weakness/strength.',false,true),
 entry('bitcoin',5,'Bitcoin performance',['BTC'],'log',1,'Log of daily BTC/USD close; Visser mentions Bitcoin.',true,true),
 entry('em_fx',5,'Emerging-market currency basket',['DEXMXUS','DEXBZUS','DEXSFUS'],'fxbasket',1,'Equal-weight mean of inverse log exchange rates. Higher means EM currencies stronger.'),
 entry('safe_assets',5,'Safe-asset demand stress',['OFR_SAFE'],'level',-1,'OFR safe assets contribution; lower stress is risk-on.')
];
// Every former private-only slot has a government-data alternative. The original
// ETF/price definitions remain available in local mode; histories are NEVER spliced.
const sectors=['COT_FIN','COT_IND','COT_TECH','COT_STAP','COT_UTIL'];
const alt=(id,pillar,name,keys,form,sign,description)=>({...entry(id,pillar,name,keys,form,sign,description),proxy:true});
const alternatives=[
 alt('loans',0,'Lower-grade credit premium (proxy)',['RIFSPPNA2P2D07NB','RIFSPPNAAD07NB'],'spread',-1,'Fed 7-day A2/P2 minus AA nonfinancial commercial paper rate. A lower credit quality premium is risk-on. Short-term unsecured paper, not leveraged loan returns.'),
 alt('investment_grade',0,'High-grade credit premium (proxy)',['RIFSPPNAAD07NB','EFFR'],'spread',-1,'Fed 7-day AA nonfinancial paper rate minus overnight federal funds rate. Lower spread is risk-on; maturity and quote conventions differ. Not corporate bond returns.'),
 alt('vix',1,'Volatility hedge positioning (proxy)',['COT_VIX'],'level',-1,'CFTC VIX futures asset-manager net longs as a percentage of open interest; more long-volatility positioning is treated as defensive. Not the VIX level.'),
 alt('vol_curve',1,'Acute vs baseline volatility stress (proxy)',['OFR_VOLATILITY'],'stressGap',-1,'Current OFR volatility contribution minus mean of preceding 60 sessions. More acute stress is risk-off. Not the VIX futures term structure; overlaps the OFR volatility level.'),
 alt('realized_vol',1,'Realized equity stress variation (proxy)',['OFR_EQUITY'],'diffVol',-1,'Standard deviation of daily changes in the OFR equity valuation contribution over 20 sessions. Higher variability is risk-off; not realized stock return volatility.'),
 alt('sector_dispersion',2,'Sector positioning dispersion (proxy)',sectors,'deltaDisp20',-1,'Dispersion of 20-session changes in CFTC asset-manager net positioning shares for financials, industrials, technology, staples and utilities futures. Not sector return dispersion.'),
 alt('sector_corr',2,'Equity-index positioning correlation (proxy)',['COT_SP','COT_RUSSELL','COT_NASDAQ','COT_DOW'],'positionCorr',-1,'Mean pairwise correlation of changes in the last 12 distinct common CFTC reports for S&P 500, Russell 2000, Nasdaq-100 and Dow futures. Positive shared moves treated as crowding stress; not return correlation.'),
 alt('banks',4,'Financial sector vs market positioning (proxy)',['COT_FIN','COT_SP'],'spread',1,'CFTC financial-sector futures minus E-mini S&P 500 asset-manager net positions as shares of open interest. Not specifically regional banks or equity returns.'),
 alt('equal_weight',4,'Sector positioning breadth (proxy)',sectors,'mean',1,'Equal-weight average CFTC asset-manager net positioning shares across the five sectors; broader risk exposure is treated as supportive, not stock breadth or returns.'),
 alt('small_caps',4,'Small vs large cap positioning (proxy)',['COT_RUSSELL','COT_SP'],'spread',1,'CFTC Russell 2000 minus E-mini S&P 500 asset-manager net positions as percentages of open interest. Relative positioning, not returns.'),
 alt('beta',4,'Cyclical vs defensive positioning (proxy)',sectors,'groupSpread',1,'Mean CFTC net positioning share for financials, industrials and technology minus mean for staples and utilities. Cyclicality, not a high-beta factor return.'),
 alt('bitcoin',5,'Bitcoin futures positioning (proxy)',['COT_BTC'],'level',1,'CFTC standard CME Bitcoin futures asset-manager net long share of open interest. More net long treated as risk-on; basis trades and hedges can obscure direction. Not Bitcoin spot price.')
];
const proxyById=new Map(alternatives.map(a=>[a.id,a]));
export const PUBLIC_INDICATORS=INDICATORS.map(ind=>proxyById.get(ind.id)||ind);
export const MARKET_KEYS=[...new Set(INDICATORS.filter(i=>i.market).flatMap(i=>i.keys))];
const ok=Number.isFinite, mean=a=>a.reduce((s,x)=>s+x,0)/a.length;
const sd=a=>{const m=mean(a);return Math.sqrt(mean(a.map(x=>(x-m)**2)));};
const clamp=x=>Math.max(-4,Math.min(4,x));
const rounded=x=>ok(x)?+x.toFixed(4):null;
const validDate=s=>/^\d{4}-\d{2}-\d{2}$/.test(s)&&!isNaN(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s;
const weekdays=s=>{const day=new Date(s+'T00:00:00Z').getUTCDay();return day!==0&&day!==6;};
const daysBetween=(a,b)=>(Date.parse(a)-Date.parse(b))/86400000;
const positive=a=>a.every(v=>ok(v)&&v>0);
const sourceKeys=[...new Set([...INDICATORS,...PUBLIC_INDICATORS].flatMap(i=>i.keys))];
export function parseMarketCSV(text){
 const rows=text.replace(/^\uFEFF/,'').trim().split(/\r?\n/);
 const cols=rows.shift().split(',').map(s=>s.trim().replace(/^"|"$/g,'').toUpperCase());
 if(cols[0]!=='DATE'||cols.length<2||new Set(cols).size!==cols.length||cols.slice(1).some(k=>!MARKET_KEYS.includes(k)))throw Error('Use Date followed by known market CSV columns (see template).');
 const series=Object.fromEntries(cols.slice(1).map(k=>[k,{}]));let n=0;const seen=new Set();
 for(const row of rows){if(!row.trim())continue;const a=row.split(',').map(s=>s.trim().replace(/^"|"$/g,''));let d=a[0];if(a.length!==cols.length||!validDate(d)||seen.has(d))throw Error('Invalid or duplicate date/column count: '+d);seen.add(d);
  a.slice(1).forEach((v,i)=>{if(v===''||v==='.'||v==='NA')return;const x=Number(v);if(!ok(x)||x<=0)throw Error('Invalid positive close for '+cols[i+1]+' on '+d);series[cols[i+1]][d]=x;});n++;
 }
 if(!n||n>20000)throw Error('CSV must contain 1–20,000 daily observations.');
 return series;
}
export function template(){return ['Date',...MARKET_KEYS].join(',')+'\n';}
function aligned(series,dates,key){
 const obj=series[key]||{},data=Object.keys(obj).filter(d=>validDate(d)&&ok(obj[d])).sort(),pub=!MARKET_KEYS.includes(key);
 const cotKey=key.startsWith('COT_');
 // Conservative publication lags for typical releases (not exact vintage tracking).
 const lag=cotKey?7:0, maxAge=cotKey?17:key.startsWith('DEX')||key==='DTWEXBGS'?10:4;
 let j=0,last=null;
 return dates.map(d=>{while(j<data.length&&daysBetween(d,data[j])>=lag)last=data[j++];return last&&(last===d||(pub&&daysBetween(d,last)<=maxAge))?{v:obj[last],date:last}:null;});
}
function returns(a,t,n){
 const out=[];for(let i=t-n+1;i<=t;i++){if(i<1||!positive([a[i]?.v,a[i-1]?.v]))return null;out.push(Math.log(a[i].v/a[i-1].v));}return out;
}
function correlation(a,b){const ma=mean(a),mb=mean(b),den=sd(a)*sd(b);return den>1e-14?mean(a.map((x,i)=>(x-ma)*(b[i]-mb)))/den:null;}
function raw(ind,arrays,t){
 const a=arrays.map(s=>s[t]?.v);if(!a.every(ok))return null;
 let v=null;
 switch(ind.form){
  case 'level':v=a[0];break;
  case 'mean':v=mean(a);break;
  case 'groupSpread':v=mean(a.slice(0,3))-mean(a.slice(3));break;
  case 'stressGap':{const prior=arrays[0].slice(Math.max(0,t-60),t).map(x=>x?.v);if(prior.length===60&&prior.every(ok))v=a[0]-mean(prior);break;}
  case 'diffVol':{if(t>=20){const vals=arrays[0].slice(t-20,t+1).map(x=>x?.v);if(vals.every(ok))v=sd(vals.slice(1).map((x,i)=>x-vals[i]));}break;}
  case 'deltaDisp20':{const old=arrays.map(x=>x[t-20]?.v);if(old.every(ok)&&new Set(arrays.map(x=>x[t]?.date)).size===1&&new Set(arrays.map(x=>x[t-20]?.date)).size===1)v=sd(a.map((x,i)=>x-old[i]));break;}
  case 'positionCorr':{
   if(new Set(arrays.map(x=>x[t]?.date)).size!==1)break;
   const observations=[];let lastDate=null;
   for(let j=t;j>=Math.max(0,t-100)&&observations.length<13;j--){
    const observationsAt=arrays.map(x=>x[j]);const date=observationsAt[0]?.date;
    if(!date||date===lastDate||!observationsAt.every(x=>x?.date===date&&ok(x.v)))continue;
    if(lastDate&&daysBetween(lastDate,date)>14)break;
    observations.push(observationsAt.map(x=>x.v));lastDate=date;
   }
   if(observations.length===13){const changes=arrays.map((_,i)=>observations.slice(0,12).map((x,j)=>x[i]-observations[j+1][i]));const pairs=[];
    for(let i=0;i<changes.length;i++)for(let j=i+1;j<changes.length;j++)pairs.push(correlation(changes[i],changes[j]));
    if(pairs.every(ok))v=mean(pairs);}
   break;}

  case 'spread':v=a[0]-a[1];break;
  case 'ratio':if(positive(a))v=Math.log(a[0]/a[1]);break;
  case 'log':if(positive(a))v=Math.log(a[0]);break;
  case 'disp':v=sd(a);break;
  case 'fxbasket':if(positive(a))v=-mean(a.map(Math.log));break;
  case 'vol':{const r=returns(arrays[0],t,20);if(r)v=sd(r)*Math.sqrt(252)*100;break;}
  case 'retDisp':case 'fxdisp':{const r=arrays.map(s=>returns(s,t,20));if(r.every(Boolean))v=sd(r.map(x=>x.reduce((s,y)=>s+y,0)))*100;break;}
  case 'corr':{const r=arrays.map(s=>returns(s,t,20));if(r.every(Boolean)){const pairs=[];for(let i=0;i<r.length;i++)for(let j=i+1;j<r.length;j++)pairs.push(correlation(r[i],r[j]));if(pairs.every(ok))v=mean(pairs);}break;}
 }return ok(v)?ind.sign*v:null;
}
function zscore(x,prior){const a=prior.filter(ok);if(!ok(x)||a.length<126)return null;const s=sd(a);return s>1e-10?clamp((x-mean(a))/s):null;}
const safeSub=(a,b)=>ok(a)&&ok(b)?a-b:null;
// Independent, experimental Zweig-inspired thrust. These are ETF relative-strength
// relationships, not exchange-wide advance/decline counts. Only adjusted ETF histories
// may supply votes. Use the equity-session calendar, not delayed macro dates.
export const THRUST_ETFS=['SPY','BKLN','BIL','LQD','IEF','KRE','RSP','IWM','SPHB','SPLV','XLF','XLY','XLI','XLU','XLP'];
const THRUST_METHOD='etf-relative-breadth-v1';
export function calculateRecoveryThrust(privateSeries={}, {today=new Date().toISOString().slice(0,10)}={}){
 const dates=[...new Set(THRUST_ETFS.flatMap(k=>Object.keys(privateSeries[k]||{})))].filter(d=>validDate(d)&&weekdays(d)&&d<today).sort();
 const history=[];let previous=null,ema=null,washout=null,lastSignal=null,votes=0;
 for(let i=0;i<dates.length;i++){
  const date=dates[i],values=THRUST_ETFS.map(k=>privateSeries[k]?.[date]);
  const missing=THRUST_ETFS.filter((_,j)=>!ok(values[j])||values[j]<=0);
  let point={date,ema:null,advancing:null,status:'missing',recovery:null,missing,washoutAge:null,lastSignal};
  if(missing.length){previous=null;ema=null;washout=null;votes=0;history.push(point);continue;}
  const [spy,bkln,bil,lqd,ief,kre,rsp,iwm,sphb,splv,xlf,xly,xli,xlu,xlp]=values;
  const relative=[bkln/bil,lqd/ief,kre/spy,rsp/spy,iwm/spy,sphb/splv,(Math.log(xlf)+Math.log(xly)+Math.log(xli))/3-(Math.log(xlu)+Math.log(xlp))/2];
  point.status='warming';
  if(previous){
   const advancing=relative.reduce((n,x,j)=>n+(x>previous[j]?1:x<previous[j]?0:0.5),0);
   const before=ema;ema=ema===null?advancing/7:ema+(2/11)*(advancing/7-ema);votes++;
   if(ema<0.40)washout=i;
   const age=washout===null?null:i-washout;
   const ready=votes>=30;
   const recovery=ready?before!==null&&before<=0.615&&ema>0.615&&age!==null&&age<=10:null;
   if(recovery)lastSignal=date;
   point={date,status:ready?'ready':'warming',ema:rounded(ema),advancing,missing:[],washoutAge:age,recovery,lastSignal};
  }
  previous=relative;history.push(point);
 }
 const latest=history.at(-1)||{date:null,ema:null,advancing:null,status:'import',recovery:null,missing:THRUST_ETFS,washoutAge:null,lastSignal:null};
 return {method:THRUST_METHOD,experimental:true,...latest,history};
}
export function calculate(input,{today=new Date().toISOString().slice(0,10),privateSeries={},historyLimit=1800}={}){
 const series={...input,...privateSeries}, dates=Object.keys(series.DGS2||series.SPY||{}).filter(d=>validDate(d)&&weekdays(d)&&d<today&&ok((series.DGS2||series.SPY)[d])).sort();
 // Delayed OFR is the common observation-date ceiling. No mixing future observations into a daily score.
 const ofrDates=Object.keys(series.OFR_CREDIT||{}).filter(d=>validDate(d)&&d<today&&ok(series.OFR_CREDIT[d])).sort();
 const ceiling=ofrDates.at(-1)||dates.at(-1);
 const calendar=dates.filter(d=>d<=ceiling);
 const data=Object.fromEntries(sourceKeys.map(k=>[k,aligned(series,calendar,k)]));
 const privateMode=Object.keys(privateSeries).length>0;
 const definitions=privateMode?INDICATORS:PUBLIC_INDICATORS;
 const tracks=definitions.map(ind=>{const a=ind.keys.map(k=>data[k]);const levels=calendar.map((_,t)=>raw(ind,a,t));return {ind,a,levels,z:levels.map((v,t)=>zscore(v,levels.slice(Math.max(0,t-252),t)))};});
 const {history:thrustHistory,...thrust}=calculateRecoveryThrust(privateSeries,{today});
 const thrustByDate=new Map(thrustHistory.map(x=>[x.date,x.recovery]));
 const history=[],composites=[];let lastPanic=null,lastRecovery=null;
 for(let t=0;t<calendar.length;t++){
  const rows=tracks.map(({ind,levels,z,a})=>{
   const score=z[t],active=ok(score);
   const d5=active?safeSub(levels[t],levels[t-5]):null,d20=active?safeSub(levels[t],levels[t-20]):null;
   return {id:ind.id,score:rounded(score),change5:rounded(d5),change20:rounded(d20),trend5:ok(d5)?Math.sign(d5):null,trend20:ok(d20)?Math.sign(d20):null,raw:active?rounded(ind.sign*levels[t]):null,sourceDates:Object.fromEntries(ind.keys.map((k,i)=>[k,a[i][t]?.date||null]))};
  });
  const pillars=PILLARS.map((name,p)=>{const v=rows.filter((r,i)=>definitions[i].pillar===p&&ok(r.score));return {name,score:v.length?rounded(mean(v.map(r=>r.score))):null,available:v.length,total:definitions.filter(i=>i.pillar===p).length};});
  const usable=rows.filter(r=>ok(r.score)),improving=rows.filter(r=>r.trend20===1).length,evaluated=rows.filter(r=>r.trend20!==null).length,improving5=rows.filter(r=>r.trend5===1).length,evaluated5=rows.filter(r=>r.trend5!==null).length;
  const complete=usable.length===27&&evaluated===27, publicCount=definitions.filter(i=>!i.market).length, publicComplete=rows.filter((r,i)=>!definitions[i].market&&ok(r.score)).length===publicCount;
  // A partial composite remains indicative; the legacy panic rule requires all 27.
  const composite=usable.length>=12&&pillars.every(p=>ok(p.score))?mean(pillars.map(p=>p.score)):null;
  const signature=usable.map(r=>r.id).join('|');
  const comparables=composites.slice(Math.max(0,t-252)).filter(x=>x.signature===signature).map(x=>x.value);
  const riskZ=privateMode?zscore(composite,comparables):null;composites.push({signature,value:composite});
  // Alternatives have uneven report coverage. A mean of constituent z-scores is
  // interpretable without pretending to estimate a composite standard deviation.
  const riskScore=privateMode?riskZ:composite;
  const panic=privateMode&&complete&&ok(riskZ)?riskZ<=-1:null;
  if(panic)lastPanic=t;
  let legacyRecovery=null;
  if(privateMode&&complete&&ok(riskZ)){legacyRecovery=lastPanic!==null&&t>lastPanic&&t-lastPanic<=60&&improving>=20&&(lastRecovery===null||lastRecovery<lastPanic);if(legacyRecovery)lastRecovery=t;}
  const point={date:calendar[t],composite:rounded(composite),riskScore:rounded(riskScore),riskZ:rounded(riskZ),available:usable.length,publicComplete,complete,improving,evaluated,improving5,evaluated5,panic,legacyRecovery,recovery:thrustByDate.get(calendar[t])??null};
  history.push({...point,pillars,...(t===calendar.length-1?{indicators:rows}:{})});
 }
 const latest=history.at(-1)||null;
 return {version:'0.3',thrust,mode:privateMode?'local market import':'public alternatives',total:27,publicCount:definitions.filter(i=>!i.market).length,latest,history:history.slice(-historyLimit).map(({pillars,indicators,...p})=>p),asOf:latest?.date||null};
}

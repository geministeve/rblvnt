"""Retrieve non-paywalled US government financial series; no API key or paid service."""
import concurrent.futures, csv, datetime as dt, io, json, math, pathlib, re, sys, urllib.request, urllib.parse
from time import sleep
ROOT=pathlib.Path(__file__).resolve().parents[1]
START="2018-01-01"
FRED=['DCPF3M','DTWEXBGS','DEXMXUS','DEXBZUS','DEXSFUS']
TREASURY='https://home.treasury.gov/resource-center/data-chart-center/interest-rates/daily-treasury-rates.csv/all/all?type={}&field_tdr_date_value=all&page&_format=csv'
NYFED='https://markets.newyorkfed.org/api/rates/{}/{}/search.json?startDate={}&endDate={}&type=rate'
OFR='https://www.financialresearch.gov/financial-stress-index/data/fsi.csv'
OFR_COLS={'credit':'OFR_CREDIT','funding':'OFR_FUNDING','volatility':'OFR_VOLATILITY','equityvaluation':'OFR_EQUITY','safeassets':'OFR_SAFE','unitedstates':'OFR_US','otheradvancedeconomies':'OFR_AE','emergingmarkets':'OFR_EM'}
TODAY=dt.datetime.now(dt.timezone.utc).date().isoformat()
def download(url):
    for attempt in range(2):
        try:
            req=urllib.request.Request(url,headers={'User-Agent':'RBLVNT Risk Monitor research (rblvnt.com/risk/); daily data refresh','Accept':'text/csv'})
            with urllib.request.urlopen(req,timeout=25) as r:
                raw=r.read(8_000_001)
            if len(raw)>8_000_000: raise ValueError('CSV too large')
            return raw.decode('utf-8-sig')
        except Exception:
            if attempt: raise
            sleep(2)
def valid(d,v):
    if v is None or not d: return None
    try:
        date=dt.date.fromisoformat(d.strip()).isoformat()
        num=float(v)
        if START <= date < TODAY and math.isfinite(num): return date,num
    except (ValueError, TypeError): return None
def parse_fred(text,key):
    reader=csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or key not in reader.fieldnames: raise ValueError('Unexpected FRED CSV headers')
    dk=next((k for k in reader.fieldnames if k.lower() in ('date','observation_date')),None)
    if not dk: raise ValueError('Missing date')
    return dict(x for row in reader if (x:=valid(row.get(dk),row.get(key))))
def load_fred(k):
    url='https://fred.stlouisfed.org/graph/fredgraph.csv?'+urllib.parse.urlencode({'id':k})
    try: return {k:parse_fred(download(url),k)}
    except Exception:
        return {k:parse_fred(download(url+'&cosd='+START),k)}
def parse_treasury(text, fields):
    rows=csv.DictReader(io.StringIO(text)); names={k.lower():k for k in rows.fieldnames or []}
    if not all(field.lower() in names for field in fields.values()): raise ValueError('Missing Treasury columns')
    out={k:{} for k in fields}
    for row in rows:
        try: d=dt.datetime.strptime(row[names['date']],'%m/%d/%Y').date().isoformat()
        except (ValueError, KeyError): continue
        for key,field in fields.items():
            x=valid(d,row[names[field.lower()]])
            if x: out[key][x[0]]=x[1]
    return out
def treasury():
    nominal=parse_treasury(download(TREASURY.format('daily_treasury_yield_curve')),{'DGS2':'2 Yr','DGS10':'10 Yr','DGS3MO':'3 Mo'})
    real=parse_treasury(download(TREASURY.format('daily_treasury_real_yield_curve')),{'DFII5':'5 YR','REAL10':'10 YR'})
    be={d:round(v-real['REAL10'][d],4) for d,v in nominal['DGS10'].items() if d in real['REAL10']}
    return {**nominal,'DFII5':real['DFII5'],'T10YIE':be}
def nyfed(k):
    start='2018-04-03' if k=='SOFR' else START
    url=NYFED.format('secured' if k=='SOFR' else 'unsecured',k.lower(),start,TODAY)
    rows=json.loads(download(url))['refRates']
    return {k:dict(x for row in rows if row.get('type')==k and (x:=valid(row.get('effectiveDate'),row.get('percentRate'))))}
def parse_ofr(text):
    reader=csv.DictReader(io.StringIO(text)); headers={re.sub('[^a-z]','',k.lower()):k for k in reader.fieldnames or []}
    if 'date' not in headers: raise ValueError('Missing OFR date')
    # Fail closed on unknown schema; never map columns by position.
    found={v:headers[k] for k,v in OFR_COLS.items() if k in headers}
    if len(found)!=len(OFR_COLS): raise ValueError(f'OFR schema: only {len(found)} of {len(OFR_COLS)} required columns found: {list(headers)}')
    out={k:{} for k in found}
    for row in reader:
        for k,field in found.items():
            x=valid(row.get(headers['date']),row.get(field))
            if x: out[k][x[0]]=x[1]
    return out
def main():
    target=ROOT/'risk'/'public-series.json'
    old=json.loads(target.read_text()) if target.exists() else {'series':{}}
    series=dict(old.get('series',{})); errors={}; received=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures={pool.submit(load_fred,k):k for k in FRED}
        futures[pool.submit(lambda:parse_ofr(download(OFR)))]='OFR'
        futures[pool.submit(treasury)]='Treasury'
        for k in ['SOFR','EFFR']: futures[pool.submit(nyfed,k)]=k
        for future in concurrent.futures.as_completed(futures):
            k=futures[future]
            try:
                values=future.result()
                for key,observations in values.items():
                    if len(observations)<126: raise ValueError(f'{key}: insufficient observations')
                    if series.get(key) and max(observations)<max(series[key]): raise ValueError(f'{key}: source regressed')
                series.update(values);received.extend(values.keys())
            except Exception as e:
                errors[k]=str(e)[:240];print(f'{k}: {e}',file=sys.stderr)
    if not received: raise SystemExit('All sources failed; keeping previous snapshot unchanged')
    payload={'schema':1,'retrievedAt':dt.datetime.now(dt.timezone.utc).isoformat(),'series':series,'sourceErrors':errors,'latestDates':{k:max(v) for k,v in series.items() if v}}
    temp=target.with_suffix('.tmp');temp.write_text(json.dumps(payload,separators=(',',':'),allow_nan=False)+'\n');temp.replace(target)
    print('Updated',len(received),'series;',len(errors),'source errors')
if __name__=='__main__': main()

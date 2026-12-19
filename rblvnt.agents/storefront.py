"""Collect dated public series. Preserve the last good snapshot independently per source."""
from datetime import datetime,timezone,timedelta
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.parse import urljoin,quote
from bs4 import BeautifulSoup
from email.utils import parsedate_to_datetime
import csv,io,json,math,re,yaml,xml.etree.ElementTree as ET

now=datetime.now(timezone.utc)
today=now.date().isoformat()
at=now.isoformat(timespec='seconds')
path=Path('storefront.json')
data=json.loads(path.read_text()) if path.exists() else {}
jobs={}
def source(key,url):
    def register(fn):
        jobs[key]=(url,fn)
        return fn
    return register
def download(url):
    req=Request(url,headers={'User-Agent':'RBLVNT public data dashboard (https://github.com/rebelventures/rblvnt/issues)'})
    with urlopen(req,timeout=25) as r:
        return r.read(12000000).decode('utf-8-sig','replace')
def collect(item):
    key,(url,fn)=item
    try:
        if key.startswith('reports'):
            import time
            time.sleep(2+list(issuers).index(key[7:])%5)
        result=fn(download(url))
        if not result: raise ValueError('empty')
        json.dumps(result,allow_nan=False)
        print('OK',key,len(result))
        return key,dict(source=url,checked=at,failed=False,items=result)
    except Exception as e:
        print('SKIP',key,type(e).__name__,str(e)[:120])
        return key,{**data.get(key,{}),'source':url,'failed':True,'attempted':at}

@source('treasury','https://home.treasury.gov/resource-center/data-chart-center/interest-rates/pages/xml?data=daily_treasury_yield_curve&field_tdr_date_value='+str(now.year))
def treasury(raw):
    rows=[]
    for entry in ET.fromstring(raw).findall('{*}entry'):
        d={n.tag.split('}')[-1]:n.text for n in entry.iter()}
        if all(d.get(k) for k in ['NEW_DATE','BC_3MONTH','BC_2YEAR','BC_10YEAR','BC_30YEAR']):
            rows.append(dict(date=d['NEW_DATE'][:10],threeMonth=float(d['BC_3MONTH']),twoYear=float(d['BC_2YEAR']),tenYear=float(d['BC_10YEAR']),thirtyYear=float(d['BC_30YEAR'])))
    return sorted(rows,key=lambda x:x['date'])[-6:]

@source('auctions','https://www.treasurydirect.gov/TA_WS/securities/announced?format=json')
def auctions(raw):
    rows=[dict(date=x['competitiveAuctionCloseDate'][:10],event=x['securityTerm']+' '+x['securityType']+' auction',cusip=x['cusip']) for x in json.loads(raw) if (x.get('competitiveAuctionCloseDate') or '')[:10]>=today]
    return sorted(rows,key=lambda x:x['date'])[:30]

@source('fomc','https://www.federalreserve.gov/monetarypolicy/fomccalendars.htm')
def fomc(raw):
    doc=BeautifulSoup(raw,'html.parser')
    rows=[]
    for el in doc.select('.fomc-meeting'):
        head=el.find_previous(class_='panel-heading')
        if not head:continue
        year=re.search(r'20[0-9]{2}',head.get_text())
        m=el.select_one('.fomc-meeting__month')
        d=el.select_one('.fomc-meeting__date')
        if not year or not m or not d:continue
        try:
            month=m.get_text(strip=True).split('/')[-1][:3]
            end=re.findall(r'[0-9]+',d.get_text())[-1]
            dt=datetime.strptime(year[0]+month+end,'%Y%b%d').date().isoformat()
            if dt>=today:rows.append(dict(date=dt,event='FOMC meeting ends'))
        except (IndexError,ValueError):continue
    return sorted(rows,key=lambda x:x['date'])[:12]

@source('moon','https://aa.usno.navy.mil/api/moon/phases/date?date='+today+'&nump=12')
def moon(raw):
    return [dict(event=x['phase'],utc='%04d-%02d-%02dT%s:00Z'%(x['year'],x['month'],x['day'],x['time'])) for x in json.loads(raw)['phasedata']]

@source('energy','https://www.eia.gov/totalenergy/data/browser/csv.php?tbl=T01.01')
def energy(raw):

    rows={}
    for r in csv.DictReader(io.StringIO(raw)):
        m=r['YYYYMM']
        if not m.isdigit() or int(m[-2:])>12:continue
        for token,name in [('TEPRB','production'),('TETCB','consumption')]:
            if r['MSN'].startswith(token) and re.fullmatch(r'[0-9.]+',r['Value']):
                rows.setdefault(m,{'month':m})[name]=float(r['Value'])
    return [v for k,v in sorted(rows.items()) if len(v)==3][-24:]

@source('trade','https://www.census.gov/foreign-trade/balance/c0004.html')
def trade(raw):
    doc=BeautifulSoup(raw,'html.parser')
    rows=[]
    for tr in doc.select('tr'):
        c=[x.get_text(strip=True) for x in tr.select('td,th')]
        if len(c)<3:continue
        try:
            date=datetime.strptime(c[0],'%B %Y').strftime('%Y%m')
            rows.append(dict(month=date,exports=float(c[1].replace(',','')),imports=float(c[2].replace(',',''))))
        except ValueError:continue
    return sorted(rows,key=lambda x:x['month'])[-24:]

@source('ai','https://metr.org/assets/benchmark_results_1_1.yaml')
def ai(raw):
    d=yaml.safe_load(raw)

    rows=[]
    for key,item in d['results'].items():
        metrics=item['metrics']
        p=metrics.get('p50_horizon_length',{})
        if p.get('estimate') and item.get('release_date'):
            rows.append(dict(model=item.get('name',key),release=str(item['release_date'])[:10],minutes=p['estimate'],low=p.get('ci_low'),high=p.get('ci_high')))
    return sorted(rows,key=lambda r:r['minutes'],reverse=True)[:20]

@source('apps','https://rss.marketingtools.apple.com/api/v2/us/apps/top-paid/10/apps.json')
def apps(raw):
    return [dict(name=x['name'],url=x['url']) for x in json.loads(raw)['feed']['results'][:10]]
@source('games','https://store.steampowered.com/api/featuredcategories?cc=us&l=english')
def games(raw):
    return [dict(name=x['name'],url='https://store.steampowered.com/app/'+str(x['id'])+'/') for x in json.loads(raw)['top_sellers']['items'][:10]]
@source('shoes','https://www.allbirds.com/collections/mens-shoes?sort_by=best-selling')
def shoes(raw):
    doc=BeautifulSoup(raw,'html.parser')
    root=doc.select_one('#product-grid, #ProductGridContainer, main')
    links=[]
    for a in root.select('a[href*="/products/"]'):
        href=urljoin(jobs['shoes'][0],a['href'].split('?')[0])
        if not href.startswith('https://www.allbirds.com/products/') or any(x['url']==href for x in links):continue
        links.append(dict(name=href.split('/products/')[1].replace('-',' ').title()[:100],url=href))
    if not doc.select_one('option[value="best-selling"][selected]'):raise ValueError('unconfirmed ordering')
    return links[:10]

for symbol in ['BTC','ETH']:
    @source(symbol,'https://api.exchange.coinbase.com/products/'+symbol+'-USD/candles?granularity=86400')
    def candles(raw):
        return [[c[0],None,None,c[3],c[4]] for c in json.loads(raw) if datetime.fromtimestamp(c[0],timezone.utc).date()<now.date()][:280]

for name,query in [('world','international diplomacy global economy'),('technology','AI technology regulation'),('economy','US economy'),('defense','US defense budget'),('alliances','NATO defense spending')]:
    @source(name,'https://rblvnt-news.nvk8bvbqk5.chatgpt.site/api/news?q='+quote(query))
    def news(raw):
        rows=[]
        for x in json.loads(raw)['stories']:
            if not x.get('title') or not x.get('source') or not x.get('url','').startswith('https://'):continue
            try:
                try: when=datetime.fromisoformat(x['date'].replace('Z','+00:00'))
                except ValueError: when=parsedate_to_datetime(x['date'])
                when=when.astimezone(timezone.utc)
            except (KeyError,ValueError,TypeError):continue
            if now-timedelta(days=14)<=when<=now:
                rows.append(dict(title=x['title'][:240],publisher=x['source'][:90],url=x['url'][:1800],date=when.isoformat()))
        return sorted(rows,key=lambda x:x['date'],reverse=True)[:6]

# Supplemental report indexes for domestic issuers during EDGAR outages.
issuers={
 '320193':('AAPL','Apple'), '789019':('MSFT','Microsoft'), '1045810':('NVDA','NVIDIA'),
 '1652044':('GOOGL','Alphabet'), '1018724':('AMZN','Amazon'), '1326801':('META','Meta Platforms'),
 '1318605':('TSLA','Tesla'), '1050446':('MSTR','Strategy'), '1679788':('COIN','Coinbase'),
 '1783879':('HOOD','Robinhood'), '1067983':('BRK.B','Berkshire Hathaway'), '19617':('JPM','JPMorgan Chase')
}
def reports(raw):
    text=BeautifulSoup(raw,'html.parser').get_text(' ',strip=True)
    rows=[]
    for kind,date in re.findall(r'(Annual report|Quarterly report)\s+([A-Z][a-z]{2} \d{1,2}, \d{4})',text):
        stamp=datetime.strptime(date,'%b %d, %Y').date().isoformat()
        row=dict(filed=stamp,report=kind)
        if stamp<=today and row not in rows:rows.append(row)
    return sorted(rows,key=lambda x:x['filed'],reverse=True)[:12]
for cik,(ticker,name) in issuers.items():
    source('reports'+cik,'https://stockanalysis.com/stocks/'+ticker.lower()+'/filings/')(reports)

if __name__=='__main__':
    with ThreadPoolExecutor(max_workers=5) as pool:
        queue=[(key,job) for key,job in jobs.items() if not key.startswith('reports') or
               data.get(key,{}).get('checked','')[:10]!=today]
        for key,record in pool.map(collect,queue):
            if key.startswith('reports'):
                record['ticker'],record['name']=issuers[key[7:]]
            old=data.get(key,{})
            if key in ('shoes','games','apps') and not record['failed']:
                previous=old.get('items',[])
                record['previousCheck']=old.get('checked')
                for rank,row in enumerate(record['items'],1):
                    prior=next((i for i,x in enumerate(previous,1) if x['url']==row['url']),None)
                    row.update(rank=rank,previousRank=prior,change=prior-rank if prior else None)
            data[key]=record
    if not any(v.get('checked')==at for v in data.values()):raise SystemExit('No fresh data')
    path.write_text(json.dumps(data,ensure_ascii=False,indent=1,allow_nan=False)+'\n')

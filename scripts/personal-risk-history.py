"""Optional personal-use helper. Requires yfinance, which is not used on the server.
Run: python -m pip install yfinance
     python scripts/personal-risk-history.py
Read provider terms first; do not redistribute the downloaded market prices.
"""
import csv, datetime as dt, sys
from pathlib import Path
import yfinance as yf
SYMBOLS = {'BKLN':'BKLN','BIL':'BIL','LQD':'LQD','IEF':'IEF','VIX':'^VIX','VIX3M':'^VIX3M','SPY':'SPY','XLF':'XLF','XLY':'XLY','XLI':'XLI','XLU':'XLU','XLP':'XLP','KRE':'KRE','RSP':'RSP','IWM':'IWM','SPHB':'SPHB','SPLV':'SPLV','BTC':'BTC-USD'}
if __name__=='__main__':
    print('Downloading market observations for personal research only. No account or paid feed required.')
    frame=yf.download(list(SYMBOLS.values()),start='2018-01-01',end=dt.date.today().isoformat(),auto_adjust=True,progress=False,threads=False)
    if frame.empty: raise SystemExit('Provider returned no history. Try again later or use another permitted CSV source.')
    closes=frame['Close']
    out=Path('rblvnt-personal-market.csv')
    with out.open('w',newline='') as stream:
        writer=csv.writer(stream);writer.writerow(['Date',*SYMBOLS])
        for index,row in closes.iterrows():
            writer.writerow([index.date().isoformat(),*[row.get(symbol,'') if symbol in closes and not __import__('pandas').isna(row[symbol]) else '' for symbol in SYMBOLS.values()]])
    missing=[name for name,symbol in SYMBOLS.items() if symbol not in closes or closes[symbol].dropna().empty]
    print(f'Wrote {out}; import it in the website Risk Monitor. Missing: {missing or "none"}')

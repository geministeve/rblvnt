CREATE TABLE IF NOT EXISTS recovery_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ref TEXT NOT NULL UNIQUE CHECK(length(trim(ref)) BETWEEN 1 AND 96),
  entry_day TEXT NOT NULL CHECK(date(entry_day,'+0 days') IS entry_day),
  kind TEXT NOT NULL CHECK(kind IN ('cost','tip','cost_review','tip_review')),
  usd_cents INTEGER,
  sats INTEGER,
  CHECK(usd_cents IS NULL OR (typeof(usd_cents)='integer' AND usd_cents BETWEEN 0 AND 100000000000)),
  CHECK((kind='cost' AND usd_cents IS NOT NULL AND sats IS NULL)
     OR (kind='tip' AND typeof(sats)='integer' AND sats BETWEEN 1 AND 2100000000000000)
     OR (kind IN ('cost_review','tip_review') AND usd_cents IS NULL AND sats IS NULL))
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS recovery_review ON recovery_entries(substr(entry_day,1,7),kind) WHERE kind IN ('cost_review','tip_review');

CREATE VIEW IF NOT EXISTS recovery_monthly AS
WITH months AS (
  SELECT strftime('%Y-%m','now') AS month
  UNION SELECT substr(entry_day,1,7) FROM recovery_entries
), totals AS (
  SELECT month,
    SUM(CASE WHEN kind='cost' THEN usd_cents ELSE 0 END) AS costs,
    SUM(CASE WHEN kind='tip' THEN sats ELSE 0 END) AS received,
    SUM(CASE WHEN kind='tip' THEN usd_cents ELSE 0 END) AS tips,
    COUNT(CASE WHEN kind='tip' AND usd_cents IS NULL THEN 1 END) AS unpriced,
    MAX(CASE WHEN kind='cost_review' THEN id ELSE 0 END)>MAX(CASE WHEN kind='cost' THEN id ELSE 0 END) AS costs_checked,
    MAX(CASE WHEN kind='tip_review' THEN id ELSE 0 END)>MAX(CASE WHEN kind='tip' THEN id ELSE 0 END) AS tips_checked,
    MAX(CASE WHEN kind='cost_review' THEN entry_day END) AS costs_through,
    MAX(CASE WHEN kind='tip_review' THEN entry_day END) AS tips_through,
    MAX(CASE WHEN kind IN ('tip','cost') THEN entry_day ELSE '' END) AS last_entry
  FROM months LEFT JOIN recovery_entries ON substr(entry_day,1,7)=month
  GROUP BY month
)
SELECT month, costs_through, tips_through,
  CASE WHEN costs_checked OR costs>0 THEN costs END AS cost_cents,
  CASE WHEN tips_checked OR received>0 THEN received END AS tip_sats,
  CASE WHEN (tips_checked OR received>0) AND unpriced=0 THEN tips END AS tip_cents,
  unpriced AS unpriced_tips,
  CASE WHEN costs_checked AND tips_checked AND costs_through=tips_through AND costs_through>=last_entry AND unpriced=0 THEN tips-costs END AS net_cents,
  CASE WHEN costs_checked AND tips_checked AND costs_through=tips_through AND costs_through>=last_entry AND unpriced=0 AND costs>0 THEN ROUND(100.0*tips/costs,2) END AS recovery_pct,
  CASE WHEN unpriced>0 THEN 'valuation pending'
       WHEN NOT costs_checked OR NOT tips_checked OR costs_through<>tips_through OR costs_through<last_entry THEN 'review pending'
       WHEN costs=0 THEN 'no costs'
       WHEN tips>=costs THEN 'covered' ELSE 'shortfall' END AS status
FROM totals ORDER BY month DESC;
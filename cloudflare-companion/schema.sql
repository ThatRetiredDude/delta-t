-- D1 Schema for `delta-t-intel` (0a7da801-c467-4bfb-bafc-b2f3447747d4)
CREATE TABLE IF NOT EXISTS kev_catalog (
  cve_id TEXT PRIMARY KEY,
  vendor TEXT,
  product TEXT,
  vulnerability_name TEXT,
  date_added TEXT,
  due_date TEXT,
  ransomware_use TEXT,
  notes TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kev_ransomware ON kev_catalog(ransomware_use);
CREATE INDEX IF NOT EXISTS idx_kev_date_added ON kev_catalog(date_added DESC);

CREATE TABLE IF NOT EXISTS epss_scores (
  cve_id TEXT PRIMARY KEY,
  epss REAL NOT NULL,
  percentile REAL,
  score_date TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_epss_high ON epss_scores(epss DESC);

CREATE TABLE IF NOT EXISTS advisories (
  id TEXT PRIMARY KEY,
  cve_id TEXT,
  ghsa_id TEXT,
  cwe TEXT,
  cvss_version TEXT,
  cvss_vector TEXT,
  base_score REAL,
  summary TEXT,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_adv_cve ON advisories(cve_id);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  run_id TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  split_name TEXT NOT NULL,
  total_cases INTEGER NOT NULL,
  kev_recall_pct REAL,
  noise_compression_pct REAL,
  v31_v40_parity_pct REAL,
  vrt_spearman REAL,
  summary_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_source TEXT NOT NULL,
  cwe_id TEXT,
  cvss_version TEXT,
  mt_score INTEGER,
  ooda_status TEXT,
  ssvc_decision TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS historical_ledger (
  rowid INTEGER PRIMARY KEY AUTOINCREMENT,
  entry_id TEXT NOT NULL UNIQUE,
  year INTEGER NOT NULL,
  family TEXT NOT NULL,
  cwe TEXT NOT NULL,
  cvss_version TEXT NOT NULL,
  cvss_base REAL NOT NULL,
  cvss_vector TEXT NOT NULL,
  epss REAL NOT NULL,
  in_kev INTEGER NOT NULL,
  ransomware INTEGER NOT NULL,
  has_poc INTEGER NOT NULL,
  carver_prod INTEGER NOT NULL,
  vector_prod TEXT NOT NULL,
  ssvc_prod TEXT NOT NULL,
  ooda_prod TEXT NOT NULL,
  dt_prod_min REAL NOT NULL,
  dt_prod_human TEXT NOT NULL,
  rho_prod REAL NOT NULL,
  carver_hva INTEGER NOT NULL,
  ssvc_hva TEXT NOT NULL,
  ooda_hva TEXT NOT NULL,
  dt_hva_human TEXT NOT NULL,
  ledger_tag TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_tag_score ON historical_ledger(ledger_tag, carver_prod DESC, epss DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_paper ON historical_ledger(ledger_tag, cvss_base DESC, epss ASC, year DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_year ON historical_ledger(year DESC, carver_prod DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_family ON historical_ledger(family, carver_prod DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_ssvc ON historical_ledger(ssvc_prod, carver_prod DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_cwe ON historical_ledger(cwe, carver_prod DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_cvss ON historical_ledger(cvss_base DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_in_kev ON historical_ledger(in_kev, carver_prod DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_ransomware ON historical_ledger(ransomware, carver_prod DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS historical_fts USING fts5(
  entry_id,
  title,
  summary,
  cwe,
  ledger_tag,
  content='historical_ledger',
  content_rowid='rowid'
);

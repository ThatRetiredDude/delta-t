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

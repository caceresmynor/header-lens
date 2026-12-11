-- Phase 4 (v1.0.0) initial D1 schema for anonymous aggregated audit telemetry.
-- Zero-PII & Zero-Target policy:
-- NEVER store audited domain names, IP addresses, cookies, or User-Agent values.

CREATE TABLE IF NOT EXISTS audit_telemetry (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
  http_score INTEGER NOT NULL CHECK (http_score >= 0 AND http_score <= 65),
  dns_score INTEGER NOT NULL CHECK (dns_score >= 0 AND dns_score <= 35),
  grade TEXT NOT NULL CHECK (grade IN ('A+', 'A', 'B', 'C', 'D', 'F')),
  is_subdomain INTEGER NOT NULL CHECK (is_subdomain IN (0, 1)),
  has_https_redirect INTEGER NOT NULL CHECK (has_https_redirect IN (0, 1)),
  has_hsts INTEGER NOT NULL CHECK (has_hsts IN (0, 1)),
  has_csp INTEGER NOT NULL CHECK (has_csp IN (0, 1)),
  has_spf INTEGER NOT NULL CHECK (has_spf IN (0, 1)),
  has_dmarc INTEGER NOT NULL CHECK (has_dmarc IN (0, 1)),
  has_caa INTEGER NOT NULL CHECK (has_caa IN (0, 1)),
  has_dnssec INTEGER NOT NULL CHECK (has_dnssec IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_audit_telemetry_created_at
  ON audit_telemetry (created_at);

CREATE INDEX IF NOT EXISTS idx_audit_telemetry_grade
  ON audit_telemetry (grade);

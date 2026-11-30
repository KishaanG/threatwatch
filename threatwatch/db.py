"""SQLite storage. Every table is keyed by the source's own ID, so re-runs dedupe."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS kev (
  cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, date_added TEXT,
  description TEXT, required_action TEXT, due_date TEXT, ransomware TEXT, notes TEXT,
  first_seen TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS cves (
  cve_id TEXT PRIMARY KEY, description TEXT, cvss REAL, cvss_vector TEXT, severity TEXT,
  published TEXT, last_modified TEXT, cpes TEXT, refs TEXT, first_seen TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS advisories (
  ghsa_id TEXT PRIMARY KEY, cve_id TEXT, summary TEXT, severity TEXT, cvss REAL,
  published TEXT, url TEXT, packages TEXT, first_seen TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS advisories_cve ON advisories(cve_id);

CREATE TABLE IF NOT EXISTS epss (
  cve_id TEXT PRIMARY KEY, epss REAL, percentile REAL, date TEXT, updated_at TEXT);

CREATE TABLE IF NOT EXISTS iocs (
  id TEXT PRIMARY KEY, ioc TEXT, ioc_type TEXT, threat_type TEXT, malware TEXT,
  confidence INTEGER, seen TEXT, tags TEXT, reference TEXT, first_seen TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS iocs_malware ON iocs(malware);

CREATE TABLE IF NOT EXISTS news (
  id TEXT PRIMARY KEY, feed TEXT, title TEXT, link TEXT, summary TEXT, published TEXT,
  cves TEXT, first_seen TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS attack_groups (
  stix_id TEXT PRIMARY KEY, attack_id TEXT, name TEXT, aliases TEXT, description TEXT,
  url TEXT, modified TEXT);
CREATE TABLE IF NOT EXISTS attack_techniques (
  stix_id TEXT PRIMARY KEY, attack_id TEXT, name TEXT, tactics TEXT, url TEXT);
CREATE TABLE IF NOT EXISTS attack_software (
  stix_id TEXT PRIMARY KEY, attack_id TEXT, name TEXT, type TEXT, aliases TEXT, url TEXT);
CREATE TABLE IF NOT EXISTS attack_uses (
  source_id TEXT, target_id TEXT, PRIMARY KEY (source_id, target_id));

CREATE TABLE IF NOT EXISTS repos (
  name TEXT PRIMARY KEY, path TEXT UNIQUE, note TEXT, head TEXT, profile TEXT,
  profiled_at TEXT, scanned_at TEXT);
CREATE TABLE IF NOT EXISTS repo_packages (
  repo TEXT, ecosystem TEXT, name TEXT, version TEXT, lockfile TEXT, line INTEGER, scope TEXT DEFAULT '',
  PRIMARY KEY (repo, ecosystem, name, version, lockfile));
CREATE INDEX IF NOT EXISTS repo_packages_name ON repo_packages(name);

CREATE TABLE IF NOT EXISTS findings (
  repo TEXT, vuln_id TEXT, aliases TEXT, ecosystem TEXT, package TEXT, version TEXT,
  fixed TEXT, lockfile TEXT, line INTEGER, summary TEXT, severity TEXT,
  first_seen TEXT NOT NULL, last_seen TEXT, status TEXT DEFAULT 'open', scope TEXT DEFAULT '',
  PRIMARY KEY (repo, vuln_id, package, version, lockfile));

-- High-signal items already printed, so each is reported once.
CREATE TABLE IF NOT EXISTS reported (item_id TEXT PRIMARY KEY, reported_at TEXT);

-- Items already included in a daily digest (vuln ids and news:<id>), so none repeats.
CREATE TABLE IF NOT EXISTS digested (item_id TEXT PRIMARY KEY, digested_at TEXT);

-- Auto-patch attempts, one per (package version, manifest, target), so none is repeated.
-- status: running | pr_open | merged | closed | failed | rejected | already_fixed
CREATE TABLE IF NOT EXISTS patches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
  lockfile TEXT NOT NULL, target TEXT NOT NULL, vuln_ids TEXT, branch TEXT,
  status TEXT NOT NULL, detail TEXT, pr_url TEXT, checks TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (repo, ecosystem, package, version, lockfile, target));
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL" if str(path) != ":memory:" else "PRAGMA journal_mode=MEMORY")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


MIGRATIONS = {"repo_packages": {"scope": "TEXT DEFAULT ''"}, "findings": {"scope": "TEXT DEFAULT ''"}}


def _migrate(conn):
    """Add columns introduced after a database was first created."""
    for table, cols in MIGRATIONS.items():
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for col, decl in cols.items():
            if col not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    conn.commit()


def get_meta(conn, key, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(conn, key, value):
    conn.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, str(value)))


def upsert(conn, table: str, key: str, row: dict, keep: tuple = ("first_seen",)) -> bool:
    """Insert or update `row`. Returns True if the key was new. Columns in `keep`
    are never overwritten on update."""
    row = {k: (json.dumps(v) if isinstance(v, (list, dict)) else v) for k, v in row.items()}
    exists = conn.execute(f"SELECT 1 FROM {table} WHERE {key}=?", (row[key],)).fetchone()
    if exists:
        cols = [c for c in row if c != key and c not in keep]
        if cols:
            conn.execute(f"UPDATE {table} SET {', '.join(c + '=?' for c in cols)} WHERE {key}=?",
                         [row[c] for c in cols] + [row[key]])
        return False
    cols = list(row)
    conn.execute(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                 [row[c] for c in cols])
    return True


def loads(value, default=None):
    if value is None:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default

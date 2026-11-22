"""FIRST EPSS scores for every CVE we hold."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ..config import collector_cfg
from ..db import loads, now_iso
from ..util import fetch

NAME = "epss"
DEFAULT_URL = "https://api.first.org/data/v1/epss"
BATCH = 100


def all_cves(conn) -> set[str]:
    cves = {r[0] for r in conn.execute("SELECT cve_id FROM kev")}
    cves |= {r[0] for r in conn.execute("SELECT cve_id FROM cves")}
    cves |= {r[0] for r in conn.execute("SELECT cve_id FROM advisories WHERE cve_id IS NOT NULL")}
    for (c,) in conn.execute("SELECT cves FROM news"):
        cves |= set(loads(c, []))
    for (a,) in conn.execute("SELECT aliases FROM findings"):
        cves |= {x for x in loads(a, []) if x.startswith("CVE-")}
    return {c for c in cves if c and c.startswith("CVE-")}


def stale(conn, cves: set[str], hours: float) -> list[str]:
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).replace(microsecond=0).isoformat()
    fresh = {r[0] for r in conn.execute("SELECT cve_id FROM epss WHERE updated_at >= ?", (cutoff,))}
    return sorted(cves - fresh)


def ingest(conn, data: dict) -> int:
    ts, n = now_iso(), 0
    for row in data.get("data") or []:
        cve = str(row.get("cve", "")).upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            e, p = float(row.get("epss")), float(row.get("percentile"))
        except (TypeError, ValueError):
            continue
        conn.execute("INSERT INTO epss(cve_id,epss,percentile,date,updated_at) VALUES(?,?,?,?,?) "
                     "ON CONFLICT(cve_id) DO UPDATE SET epss=excluded.epss, percentile=excluded.percentile, "
                     "date=excluded.date, updated_at=excluded.updated_at",
                     (cve, e, p, str(row.get("date", ""))[:16], ts))
        n += 1
    return n


def collect(conn, cfg, sess, secrets) -> dict:
    c = collector_cfg(cfg, NAME)
    url = c.get("url", DEFAULT_URL)
    todo = stale(conn, all_cves(conn), float(c.get("refresh_hours", 24)))
    updated = 0
    for i in range(0, len(todo), BATCH):
        batch = todo[i:i + BATCH]
        data = json.loads(fetch(sess, url, params={"cve": ",".join(batch)}, timeout=60))
        updated += ingest(conn, data)
        # CVEs with no EPSS yet (very new) are marked checked so they are retried next refresh.
        ts = now_iso()
        conn.executemany("INSERT INTO epss(cve_id,updated_at) VALUES(?,?) ON CONFLICT(cve_id) "
                         "DO UPDATE SET updated_at=excluded.updated_at WHERE epss IS NULL",
                         [(cve, ts) for cve in batch])
    return {"updated": updated, "requested": len(todo)}

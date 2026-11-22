"""NVD CVE API 2.0: newly published CVEs with CVSS >= min_cvss."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from ..config import collector_cfg
from ..db import get_meta, now_iso, set_meta, upsert
from ..util import clean_text, fetch, safe_url

NAME = "nvd"
DEFAULT_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=119)  # API limit is 120 days per query


def score(cve: dict):
    """(score, vector, severity) preferring CVSS v4.0 > v3.1 > v3.0, Primary source first."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda m: m.get("type") != "Primary")
        d = entries[0].get("cvssData") or {}
        try:
            return float(d.get("baseScore")), d.get("vectorString", ""), d.get("baseSeverity", "")
        except (TypeError, ValueError):
            continue
    return None, "", ""


def ingest(conn, data: dict, min_cvss: float) -> int:
    ts, new = now_iso(), 0
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = clean_text(cve.get("id"), 32).upper()
        s, vector, sev = score(cve)
        if not cve_id.startswith("CVE-") or s is None or s < min_cvss:
            continue
        desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
        cpes = sorted({m.get("criteria", "") for c in cve.get("configurations") or []
                       for n in c.get("nodes") or [] for m in n.get("cpeMatch") or [] if m.get("vulnerable")})
        refs = [u for u in (safe_url(r.get("url")) for r in (cve.get("references") or [])[:10]) if u]
        new += upsert(conn, "cves", "cve_id", {
            "cve_id": cve_id, "description": clean_text(desc, 800), "cvss": s,
            "cvss_vector": clean_text(vector, 200), "severity": clean_text(sev, 16),
            "published": clean_text(cve.get("published"), 40),
            "last_modified": clean_text(cve.get("lastModified"), 40),
            "cpes": [clean_text(c, 200) for c in cpes[:50]], "refs": refs, "first_seen": ts,
        })
    return new


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def collect(conn, cfg, sess, secrets) -> dict:
    c = collector_cfg(cfg, NAME)
    url = c.get("url", DEFAULT_URL)
    min_cvss = float(c.get("min_cvss", 9.0))
    end = datetime.now(timezone.utc).replace(tzinfo=None)
    last = get_meta(conn, "nvd_last_end")
    start = (datetime.fromisoformat(last) - timedelta(hours=2)) if last else \
        end - timedelta(days=float(c.get("initial_lookback_days", 3)))
    start = max(start, end - MAX_WINDOW)
    headers = {"apiKey": secrets["NVD_API_KEY"]} if secrets.get("NVD_API_KEY") else {}
    pause = 0.7 if headers else 6.5  # public rate limit: 5 requests / 30s
    new, index, total = 0, 0, None
    while total is None or index < total:
        params = {"pubStartDate": _fmt(start), "pubEndDate": _fmt(end),
                  "resultsPerPage": PAGE, "startIndex": index}
        data = json.loads(fetch(sess, url, params=params, headers=headers, timeout=120))
        new += ingest(conn, data, min_cvss)
        total = int(data.get("totalResults", 0))
        index += int(data.get("resultsPerPage", PAGE)) or PAGE
        if index < total:
            time.sleep(pause)
    set_meta(conn, "nvd_last_end", end.isoformat())
    return {"new": new, "scanned": total}

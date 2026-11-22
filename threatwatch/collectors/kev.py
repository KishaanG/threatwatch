"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

import json

from ..config import collector_cfg
from ..db import now_iso, upsert
from ..util import clean_text, fetch

NAME = "kev"
DEFAULT_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def ingest(conn, data: dict) -> int:
    ts, new = now_iso(), 0
    for v in data.get("vulnerabilities") or []:
        cve = clean_text(v.get("cveID"), 32).upper()
        if not cve.startswith("CVE-"):
            continue
        new += upsert(conn, "kev", "cve_id", {
            "cve_id": cve,
            "vendor": clean_text(v.get("vendorProject"), 120),
            "product": clean_text(v.get("product"), 120),
            "name": clean_text(v.get("vulnerabilityName"), 200),
            "date_added": clean_text(v.get("dateAdded"), 32),
            "description": clean_text(v.get("shortDescription"), 800),
            "required_action": clean_text(v.get("requiredAction"), 400),
            "due_date": clean_text(v.get("dueDate"), 32),
            "ransomware": clean_text(v.get("knownRansomwareCampaignUse"), 32),
            "notes": clean_text(v.get("notes"), 400),
            "first_seen": ts,
        })
    return new


def collect(conn, cfg, sess, secrets) -> dict:
    url = collector_cfg(cfg, NAME).get("url", DEFAULT_URL)
    data = json.loads(fetch(sess, url))
    return {"new": ingest(conn, data)}

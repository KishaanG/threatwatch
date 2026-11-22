"""abuse.ch ThreatFox recent IOCs. IOCs are stored as inert text only."""
from __future__ import annotations

import json

from ..config import collector_cfg
from ..db import now_iso, upsert
from ..util import clean_text, fetch, safe_url

NAME = "threatfox"
DEFAULT_URL = "https://threatfox-api.abuse.ch/api/v1/"


def ingest(conn, data: dict) -> int:
    if data.get("query_status") not in ("ok", None):
        raise RuntimeError(f"threatfox query_status={clean_text(data.get('query_status'), 60)}")
    ts, new = now_iso(), 0
    for i in data.get("data") or []:
        if not isinstance(i, dict) or i.get("id") is None:
            continue
        tags = i.get("tags") or []
        new += upsert(conn, "iocs", "id", {
            "id": f"threatfox:{clean_text(i.get('id'), 32)}",
            "ioc": clean_text(i.get("ioc"), 500),
            "ioc_type": clean_text(i.get("ioc_type"), 40),
            "threat_type": clean_text(i.get("threat_type"), 60),
            "malware": clean_text(i.get("malware_printable") or i.get("malware"), 120),
            "confidence": int(i.get("confidence_level") or 0),
            "seen": clean_text(i.get("first_seen"), 40),
            "tags": [clean_text(t, 60) for t in tags if t][:20] if isinstance(tags, list) else [],
            "reference": safe_url(i.get("reference")),
            "first_seen": ts,
        })
    return new


def collect(conn, cfg, sess, secrets) -> dict:
    key = secrets.get("ABUSECH_KEY")
    if not key:
        return {"skipped": "no ABUSECH_KEY"}
    c = collector_cfg(cfg, NAME)
    body = json.dumps({"query": "get_iocs", "days": int(c.get("days", 1))})
    raw = fetch(sess, c.get("url", DEFAULT_URL), method="POST", data=body,
                headers={"Auth-Key": key, "Content-Type": "application/json"}, timeout=60)
    return {"new": ingest(conn, json.loads(raw))}

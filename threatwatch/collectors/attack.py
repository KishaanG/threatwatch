"""MITRE ATT&CK Enterprise STIX bundle: groups, aliases, techniques, software.
Refreshed at most every `refresh_days`."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from ..config import collector_cfg
from ..db import get_meta, set_meta
from ..util import clean_text, fetch, safe_url

NAME = "attack"
DEFAULT_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
               "enterprise-attack/enterprise-attack.json")


def _ext(obj):
    for r in obj.get("external_references") or []:
        if r.get("source_name") == "mitre-attack":
            return clean_text(r.get("external_id"), 20), safe_url(r.get("url"))
    return "", ""


def _live(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def ingest(conn, bundle: dict) -> dict:
    objs = [o for o in bundle.get("objects") or [] if isinstance(o, dict) and _live(o)]
    groups, techs, soft, uses = [], [], [], []
    for o in objs:
        t = o.get("type")
        if t == "intrusion-set":
            aid, url = _ext(o)
            aliases = [clean_text(a, 120) for a in o.get("aliases") or [] if a]
            groups.append((o["id"], aid, clean_text(o.get("name"), 120), json.dumps(aliases),
                           clean_text(o.get("description"), 2000), url, o.get("modified", "")))
        elif t == "attack-pattern":
            aid, url = _ext(o)
            tactics = [p.get("phase_name") for p in o.get("kill_chain_phases") or []
                       if p.get("kill_chain_name") == "mitre-attack"]
            techs.append((o["id"], aid, clean_text(o.get("name"), 200), json.dumps(tactics), url))
        elif t in ("malware", "tool"):
            aid, url = _ext(o)
            aliases = [clean_text(a, 120) for a in o.get("x_mitre_aliases") or [] if a]
            soft.append((o["id"], aid, clean_text(o.get("name"), 120), t, json.dumps(aliases), url))
    live_ids = {o["id"] for o in objs}
    for o in objs:
        if (o.get("type") == "relationship" and o.get("relationship_type") == "uses"
                and str(o.get("source_ref", "")).startswith("intrusion-set--")
                and o.get("source_ref") in live_ids and o.get("target_ref") in live_ids):
            uses.append((o["source_ref"], o["target_ref"]))
    if not groups:
        raise ValueError("ATT&CK bundle contained no intrusion sets; keeping previous data")
    for table in ("attack_groups", "attack_techniques", "attack_software", "attack_uses"):
        conn.execute(f"DELETE FROM {table}")
    conn.executemany("INSERT INTO attack_groups VALUES (?,?,?,?,?,?,?)", groups)
    conn.executemany("INSERT INTO attack_techniques VALUES (?,?,?,?,?)", techs)
    conn.executemany("INSERT INTO attack_software VALUES (?,?,?,?,?,?)", soft)
    conn.executemany("INSERT OR IGNORE INTO attack_uses VALUES (?,?)", uses)
    return {"groups": len(groups), "techniques": len(techs), "software": len(soft), "uses": len(uses)}


def collect(conn, cfg, sess, secrets, force: bool = False) -> dict:
    c = collector_cfg(cfg, NAME)
    last = get_meta(conn, "attack_refreshed")
    if not force and last and datetime.fromisoformat(last) > \
            datetime.now(timezone.utc) - timedelta(days=float(c.get("refresh_days", 7))):
        return {"skipped": f"fresh (refreshed {last[:10]})"}
    bundle = json.loads(fetch(sess, c.get("url", DEFAULT_URL), timeout=300))
    stats = ingest(conn, bundle)
    set_meta(conn, "attack_refreshed", datetime.now(timezone.utc).isoformat())
    return stats

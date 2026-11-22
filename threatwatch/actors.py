"""Threat actor lookup and detection against MITRE ATT&CK data."""
from __future__ import annotations

import re

from .db import loads

# Aliases that are ordinary words would flag everything.
_MIN_ALIAS = 4
_STOP = {"gold", "storm", "spider", "panda", "bear", "kitten", "chollima", "typhoon", "blizzard", "sleet",
         "tempest", "sandstorm", "dust", "taurus", "equation", "magic", "patchwork", "inception",
         "the", "group", "team", "operation", "admin", "silence", "machete", "night dragon",
         "agenda", "royal", "empire", "expand", "responder", "mythic", "impact", "cobalt"}


def _group_index(conn):
    rows = conn.execute("SELECT stix_id, attack_id, name, aliases FROM attack_groups").fetchall()
    idx = []
    for r in rows:
        names = {r["name"], *loads(r["aliases"], [])}
        names = {n for n in names if n and len(n) >= _MIN_ALIAS and n.lower() not in _STOP}
        idx.append((r, names))
    return idx


def detect(conn, text: str) -> list[dict]:
    """ATT&CK groups named in `text` (case-sensitive whole-word alias match)."""
    if not text:
        return []
    found = []
    for r, names in _group_index(conn):
        hit = sorted(n for n in names if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", text))
        if hit:
            found.append({"name": r["name"], "attack_id": r["attack_id"], "matched": hit[0]})
    for s in conn.execute("SELECT stix_id, attack_id, name, aliases, type FROM attack_software").fetchall():
        names = {n for n in {s["name"], *loads(s["aliases"], [])} if len(n) >= 5 and n.lower() not in _STOP}
        hit = sorted(n for n in names if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", text))
        if hit:
            users = conn.execute("SELECT g.name, g.attack_id FROM attack_uses u JOIN attack_groups g "
                                 "ON g.stix_id=u.source_id WHERE u.target_id=? LIMIT 5", (s["stix_id"],)).fetchall()
            found.append({"software": s["name"], "attack_id": s["attack_id"], "type": s["type"],
                          "used_by": [f'{u["name"]} ({u["attack_id"]})' for u in users]})
    return found[:10]


def find_group(conn, query: str):
    q = query.strip().lower()
    rows = conn.execute("SELECT * FROM attack_groups").fetchall()
    for r in rows:  # exact id / name / alias
        if q in {r["attack_id"].lower(), r["name"].lower(), *(a.lower() for a in loads(r["aliases"], []))}:
            return r, []
    partial = [r for r in rows if q in r["name"].lower() or any(q in a.lower() for a in loads(r["aliases"], []))]
    if len(partial) == 1:
        return partial[0], []
    return None, partial


def actor_info(conn, query: str) -> dict:
    g, candidates = find_group(conn, query)
    if not g:
        if not conn.execute("SELECT 1 FROM attack_groups LIMIT 1").fetchone():
            return {"error": "ATT&CK data not loaded yet; run threatwatch.sh first"}
        return {"error": f"no ATT&CK group matches {query!r}",
                "candidates": [f'{c["name"]} ({c["attack_id"]})' for c in candidates[:20]]}
    techs = conn.execute("SELECT t.attack_id, t.name, t.tactics FROM attack_uses u JOIN attack_techniques t "
                         "ON t.stix_id=u.target_id WHERE u.source_id=? ORDER BY t.attack_id", (g["stix_id"],)).fetchall()
    soft = conn.execute("SELECT s.attack_id, s.name, s.type FROM attack_uses u JOIN attack_software s "
                        "ON s.stix_id=u.target_id WHERE u.source_id=? ORDER BY s.name", (g["stix_id"],)).fetchall()
    return {
        "name": g["name"], "attack_id": g["attack_id"], "aliases": loads(g["aliases"], []), "url": g["url"],
        "description": g["description"], "modified": g["modified"],
        "techniques": [{"id": t["attack_id"], "name": t["name"], "tactics": loads(t["tactics"], [])} for t in techs],
        "software": [{"id": s["attack_id"], "name": s["name"], "type": s["type"]} for s in soft],
    }

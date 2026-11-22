"""GitHub Advisory Database via `gh api /advisories` (critical + high)."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone

from ..config import collector_cfg
from ..db import get_meta, now_iso, set_meta, upsert
from ..util import clean_text, safe_url

NAME = "ghsa"


def run_gh(args: list[str]) -> str:
    # Argument list, no shell: nothing from a feed ever reaches this command line.
    res = subprocess.run(["gh", "api", *args], capture_output=True, text=True, timeout=300)
    if res.returncode != 0:
        raise RuntimeError(f"gh api failed: {res.stderr.strip()[:300]}")
    return res.stdout


def parse_lines(text: str) -> list[dict]:
    """`gh api --paginate --jq '.[]'` prints one JSON object per line."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def ingest(conn, advisories: list[dict]) -> int:
    ts, new = now_iso(), 0
    for a in advisories:
        ghsa = clean_text(a.get("ghsa_id"), 40)
        if not ghsa.startswith("GHSA-"):
            continue
        cvss = (a.get("cvss") or {}).get("score")
        for sev in (a.get("cvss_severities") or {}).values():
            if isinstance(sev, dict) and sev.get("score") is not None:
                cvss = max(float(cvss or 0), float(sev["score"]))
        pkgs = []
        for v in a.get("vulnerabilities") or []:
            p = v.get("package") or {}
            pkgs.append({
                "ecosystem": clean_text(p.get("ecosystem"), 32),
                "name": clean_text(p.get("name"), 200),
                "range": clean_text(v.get("vulnerable_version_range"), 200),
                "fixed": clean_text(v.get("first_patched_version") if isinstance(v.get("first_patched_version"), str)
                                    else (v.get("first_patched_version") or {}).get("identifier"), 64),
            })
        new += upsert(conn, "advisories", "ghsa_id", {
            "ghsa_id": ghsa,
            "cve_id": clean_text(a.get("cve_id"), 32).upper() or None,
            "summary": clean_text(a.get("summary"), 400),
            "severity": clean_text(a.get("severity"), 16),
            "cvss": float(cvss) if cvss else None,
            "published": clean_text(a.get("published_at"), 40),
            "url": safe_url(a.get("html_url")),
            "packages": pkgs,
            "first_seen": ts,
        })
    return new


def collect(conn, cfg, sess, secrets, runner=run_gh) -> dict:
    c = collector_cfg(cfg, NAME)
    now = datetime.now(timezone.utc)
    last = get_meta(conn, "ghsa_last")
    since = (datetime.fromisoformat(last) - timedelta(days=1)) if last else \
        now - timedelta(days=float(c.get("initial_lookback_days", 7)))
    new = 0
    for sev in c.get("severities", ["critical", "high"]):
        out = runner(["-X", "GET", "/advisories", "--paginate", "--jq", ".[]",
                      "-f", "type=reviewed", "-f", f"severity={sev}", "-f", "per_page=100",
                      "-f", f"published=>={since.date().isoformat()}"])
        new += ingest(conn, parse_lines(out))
    set_meta(conn, "ghsa_last", now.isoformat())
    return {"new": new}

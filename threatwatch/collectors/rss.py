"""RSS/Atom feeds listed in config.yaml. Stored as untrusted plain text; links
are recorded but never fetched."""
from __future__ import annotations

import calendar
import hashlib
import logging
from datetime import datetime, timezone

import feedparser

from ..db import now_iso, upsert
from ..util import clean_text, fetch, find_cves, safe_url

NAME = "rss"
log = logging.getLogger("threatwatch.rss")
MAX_FEED_BYTES = 10 * 1024 * 1024


def _published(entry) -> str:
    for key in ("published_parsed", "updated_parsed"):
        t = entry.get(key)
        if t:
            try:
                return datetime.fromtimestamp(calendar.timegm(t), timezone.utc).replace(microsecond=0).isoformat()
            except (OverflowError, ValueError, TypeError):
                pass
    return ""


def ingest(conn, feed_name: str, raw: bytes) -> int:
    parsed = feedparser.parse(raw)
    if parsed.bozo and not parsed.entries:
        raise ValueError(f"unparseable feed: {clean_text(parsed.get('bozo_exception'), 200)}")
    ts, new = now_iso(), 0
    for e in parsed.entries:
        link = safe_url(e.get("link"))
        title = clean_text(e.get("title"), 300)
        if not (link or title):
            continue
        key = e.get("id") or link or title
        summary = clean_text(e.get("summary") or e.get("description"), 800)
        new += upsert(conn, "news", "id", {
            "id": hashlib.sha256(f"{feed_name}|{key}".encode()).hexdigest()[:24],
            "feed": clean_text(feed_name, 80), "title": title, "link": link, "summary": summary,
            "published": _published(e), "cves": find_cves(f"{title} {summary}"), "first_seen": ts,
        })
    return new


def collect(conn, cfg, sess, secrets) -> dict:
    """Each feed fails independently; one bad feed does not stop the others."""
    stats, errors = {"new": 0, "feeds": 0}, []
    for f in cfg.get("feeds") or []:
        name, url = f.get("name") or f.get("url"), f.get("url")
        if not url:
            continue
        try:
            stats["new"] += ingest(conn, name, fetch(sess, url, timeout=45, max_bytes=MAX_FEED_BYTES))
            stats["feeds"] += 1
            conn.commit()
        except Exception as exc:  # noqa: BLE001
            log.warning("feed %s failed: %s", name, exc)
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:160]}")
    if errors:
        stats["errors"] = errors
    return stats

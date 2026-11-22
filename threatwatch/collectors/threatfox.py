"""abuse.ch ThreatFox recent IOCs from the authenticated export file.

The get_iocs API response is intermittently truncated server-side, so this
collector downloads the `recent.json` export instead (~5.5 MB, regenerated every
5 minutes). The download is streamed to a temp file under data/tmp/threatfox/,
resumed with HTTP Range requests whenever the stream breaks, verified against
the byte count and the ETag (MD5) and deleted as soon as ingestion finishes.

The API key is part of the URL path. It is redacted from every log line and
exception message this module produces. File contents are untrusted data: IOCs
are stored as inert text only and nothing they point to is ever fetched.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import requests

from .. import cache
from ..config import collector_cfg
from ..db import now_iso, upsert
from ..util import USER_AGENT, clean_text, redact, register_secret, safe_url

NAME = "threatfox"
DEFAULT_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.json"
MAX_REQUESTS = 60
MAX_BYTES = 50 * 1024 * 1024
CHUNK = 65536

log = logging.getLogger("threatwatch.threatfox")

_CONTENT_RANGE_RE = re.compile(r"^\s*bytes\s+(?:(\d+)-(\d+)|\*)/(\d+|\*)\s*$", re.I)
_MD5_RE = re.compile(r"^[0-9a-f]{32}$", re.I)
_STREAM_ERRORS = (requests.exceptions.ChunkedEncodingError, requests.exceptions.ConnectionError,
                  requests.exceptions.Timeout)


class ThreatFoxError(RuntimeError):
    """Collector failure. Messages never contain the API key."""


# ---------- download ----------

def _md5_etag(etag: str | None) -> str | None:
    """The ETag as a lowercase MD5 hex digest, or None if it is not one."""
    if not etag:
        return None
    v = etag.strip().strip('"')
    return v.lower() if _MD5_RE.match(v) else None


def _content_range(value: str | None) -> tuple[int | None, int | None]:
    """(start, total) from a Content-Range header; None where unknown."""
    m = _CONTENT_RANGE_RE.match(value or "")
    if not m:
        return None, None
    start = int(m.group(1)) if m.group(1) is not None else None
    total = int(m.group(3)) if m.group(3) != "*" else None
    return start, total


def download(sess, url: str, dest: Path, *, secret: str = "", max_requests: int = MAX_REQUESTS,
             max_bytes: int = MAX_BYTES, timeout: int = 60, sleep=time.sleep) -> dict:
    """Stream `url` into `dest`, resuming with Range requests on broken or short
    streams until the size reported by Content-Range / Content-Length is reached.
    Restarts from byte 0 if the ETag changes or the server ignores the Range.
    Verifies the MD5 when the ETag is a 32-hex digest. Returns
    {"bytes", "requests", "resumes", "restarts", "md5_verified"}; raises ThreatFoxError."""

    def safe(x) -> str:
        return redact(x, (secret, quote(secret, safe="")) if secret else ())

    got, total, etag = 0, None, None
    n_req = resumes = restarts = 0
    with open(dest, "wb") as f:

        def restart(reason: str) -> None:
            nonlocal got, total, etag, restarts
            restarts += 1
            log.info("threatfox: %s; restarting download from byte 0", reason)
            f.seek(0)
            f.truncate()
            got, total, etag = 0, None, None

        while total is None or got < total:
            if n_req >= max_requests:
                raise ThreatFoxError(f"download incomplete after {n_req} requests "
                                     f"({got}/{total if total is not None else '?'} bytes)")
            if n_req:
                sleep(min(0.5 * n_req, 3.0))
            n_req += 1
            headers = {"Accept-Encoding": "identity", "User-Agent": USER_AGENT}
            if got:
                headers["Range"] = f"bytes={got}-"
            try:
                r = sess.get(url, headers=headers, stream=True, timeout=timeout, allow_redirects=False)
            except _STREAM_ERRORS as exc:
                log.info("threatfox: request %d failed (%s); retrying", n_req, type(exc).__name__)
                continue
            try:
                status = r.status_code
                r_etag = r.headers.get("ETag")
                if status == 416:
                    _, t = _content_range(r.headers.get("Content-Range"))
                    if t is not None and t == got:
                        total = t
                        break
                    restart(f"server rejected range at byte {got} (HTTP 416)")
                    continue
                if status not in (200, 206):
                    raise ThreatFoxError(f"HTTP {status} from ThreatFox export")
                if etag and r_etag and r_etag != etag:
                    restart("ETag changed mid-download (file regenerated)")
                    if status != 200:
                        continue  # a 206 of the new file is useless from offset 0; re-request
                if status == 200:
                    if got:
                        restart("server ignored Range and sent the full body")
                    cl = r.headers.get("Content-Length")
                    total = int(cl) if cl and cl.isdigit() else None
                else:  # 206
                    start, t = _content_range(r.headers.get("Content-Range"))
                    if start != got or t is None:
                        restart(f"unexpected Content-Range for resume at byte {got}")
                        continue
                    total = t
                if total is not None and total > max_bytes:
                    raise ThreatFoxError(f"export is {total} bytes, over the {max_bytes} byte cap")
                etag = etag or r_etag
                try:
                    for chunk in r.iter_content(CHUNK):
                        if not chunk:
                            continue
                        got += len(chunk)
                        if got > max_bytes or (total is not None and got > total):
                            raise ThreatFoxError(f"received {got} bytes, more than expected "
                                                 f"({total if total is not None else max_bytes})")
                        f.write(chunk)
                except _STREAM_ERRORS as exc:
                    resumes += 1
                    log.info("threatfox: stream broke at %d/%s bytes (%s); resuming (request %d/%d)",
                             got, total if total is not None else "?", type(exc).__name__,
                             n_req, max_requests)
                    continue
                if total is None:
                    # No size reported: ask for the rest; a 416 "bytes */N" tells us N.
                    continue
                if got < total:
                    resumes += 1
                    log.info("threatfox: short read %d/%d bytes; resuming (request %d/%d)",
                             got, total, n_req, max_requests)
            except ThreatFoxError:
                raise
            except Exception as exc:  # noqa: BLE001 - anything else, with the key stripped
                raise ThreatFoxError(safe(f"download failed: {type(exc).__name__}: {exc}")) from None
            finally:
                close = getattr(r, "close", None)
                if close:
                    close()

    size = dest.stat().st_size
    if size != total:
        raise ThreatFoxError(f"size mismatch: wrote {size} bytes, expected {total}")
    want = _md5_etag(etag)
    if want:
        h = hashlib.md5()  # noqa: S324 - integrity check against the server's ETag, not security
        with open(dest, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        if h.hexdigest() != want:
            raise ThreatFoxError(f"MD5 mismatch: body {h.hexdigest()} != ETag {want}")
    else:
        log.info("threatfox: ETag is not an MD5 digest; verified by byte count and JSON only")
    return {"bytes": size, "requests": n_req, "resumes": resumes, "restarts": restarts,
            "md5_verified": bool(want)}


# ---------- ingest ----------

def _parse_seen(value) -> datetime | None:
    if not value:
        return None
    v = str(value).strip().replace(" UTC", "").replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _records(data):
    """(ioc_id, record) pairs from the export: {"<id>": [ {record}, ... ], ...}."""
    if not isinstance(data, dict):
        raise ThreatFoxError("export is not a JSON object")
    if "query_status" in data:  # an API-style error document instead of the export
        raise ThreatFoxError(f"threatfox query_status={clean_text(data.get('query_status'), 60)}")
    for ioc_id, recs in data.items():
        for rec in recs if isinstance(recs, list) else [recs]:
            if isinstance(rec, dict):
                yield ioc_id, rec


def _tags(value) -> list[str]:
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list):
        return []
    return [t for t in (clean_text(t, 60) for t in value if t) if t][:20]


def _confidence(value) -> int:
    try:
        return max(0, min(100, int(value or 0)))
    except (TypeError, ValueError):
        return 0


def ingest(conn, data, days: float = 1, now: datetime | None = None) -> dict:
    """Store IOCs first seen within the last `days`. Returns {"new", "in_window", "total"}."""
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=float(days))
    ts, new, in_window, total = now_iso(), 0, 0, 0
    for ioc_id, i in _records(data):
        total += 1
        seen_raw = i.get("first_seen_utc") or i.get("first_seen")
        seen = _parse_seen(seen_raw)
        if seen is None or seen < cutoff:
            continue
        rid = clean_text(i.get("id") or ioc_id, 32)
        if not rid:
            continue
        in_window += 1
        new += upsert(conn, "iocs", "id", {
            "id": f"threatfox:{rid}",
            "ioc": clean_text(i.get("ioc_value") or i.get("ioc"), 500),
            "ioc_type": clean_text(i.get("ioc_type"), 40),
            "threat_type": clean_text(i.get("threat_type"), 60),
            "malware": clean_text(i.get("malware_printable") or i.get("malware"), 120),
            "confidence": _confidence(i.get("confidence_level")),
            "seen": clean_text(seen_raw, 40),
            "tags": _tags(i.get("tags")),
            "reference": safe_url(i.get("reference")),
            "first_seen": ts,
        })
    return {"new": new, "in_window": in_window, "total": total}


# ---------- collector ----------

def _download_session(sess):
    """A plain session for the export: no urllib3 Retry adapter (its warnings
    would print the URL, key included). Our resume loop does the retrying.
    Test doubles are used as given."""
    if not isinstance(sess, requests.Session):
        return sess
    s = requests.Session()
    s.headers.update(sess.headers)
    adapter = requests.adapters.HTTPAdapter(max_retries=0)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


def collect(conn, cfg, sess, secrets, *, sleep=time.sleep) -> dict:
    tmp_dir = cache.tmp_root() / NAME
    try:
        cache.sweep(cache.tmp_root(), cache.retention_hours(cfg))
    except Exception as exc:  # noqa: BLE001 - housekeeping never blocks collection
        log.warning("threatfox: cache sweep failed: %s", type(exc).__name__)

    key = secrets.get("ABUSECH_KEY")
    if not key:
        return {"skipped": "no ABUSECH_KEY"}
    register_secret(key)
    c = collector_cfg(cfg, NAME)
    template = str(c.get("url") or DEFAULT_URL)
    if "{key}" not in template:
        raise ThreatFoxError("collectors.threatfox.url must contain {key}")
    url = template.replace("{key}", quote(key, safe=""))
    days = float(c.get("days", 1))

    path = None
    dl_sess = _download_session(sess)
    try:
        tmp_dir.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix="recent-", suffix=".json.part", dir=tmp_dir)
        os.close(fd)
        path = Path(name)
        stats = download(dl_sess, url, path, secret=key, sleep=sleep,
                         max_requests=int(c.get("max_requests", MAX_REQUESTS)),
                         max_bytes=int(c.get("max_bytes", MAX_BYTES)))
        try:
            with open(path, "rb") as f:
                data = json.load(f)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ThreatFoxError(f"export is not valid JSON ({type(exc).__name__})") from None
        res = ingest(conn, data, days=days)
        return {**res, "bytes": stats["bytes"], "requests": stats["requests"],
                "resumes": stats["resumes"], "restarts": stats["restarts"],
                "md5_verified": stats["md5_verified"]}
    except ThreatFoxError as exc:
        raise ThreatFoxError(redact(str(exc), (key,))) from None
    except Exception as exc:  # noqa: BLE001 - re-raise without the key or a chained traceback
        raise ThreatFoxError(redact(f"{type(exc).__name__}: {exc}", (key, quote(key, safe="")))) from None
    finally:
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                log.warning("threatfox: could not delete temp file: %s", type(exc).__name__)
        if dl_sess is not sess:
            dl_sess.close()

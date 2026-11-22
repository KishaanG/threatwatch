"""ThreatFox export collector: resumable download, verification, temp-file
hygiene, retention sweep and API-key redaction. No network."""
import hashlib
import json
import logging
import os
import re
import time
import traceback
from datetime import datetime, timezone

import pytest
import requests

import threatwatch.config as C
from threatwatch import cache, run
from threatwatch.collectors import threatfox
from threatwatch.collectors.threatfox import ThreatFoxError, download
from threatwatch.util import RedactFilter

from conftest import fixture_json, fixture_text

KEY = "k3yS3cr3tV4lue0123456789abcdef"
URL_T = "https://threatfox.example/v2/files/exports/{key}/recent.json"


def md5(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def no_sleep(_):
    pass


def window_days() -> int:
    """Days back to 2026-11-20 so the fixture's 2026-11-21 IOCs are always in window
    (and the 2020 one never is)."""
    return (datetime.now(timezone.utc) - datetime(2026, 11, 20, tzinfo=timezone.utc)).days + 1


def big_export() -> bytes:
    """A ~300 KB export built from the fixture records."""
    base = fixture_json("threatfox.json")
    data = {}
    for n in range(1200):
        rec = dict(base["1500001"][0], ioc_value=f"198.51.100.{n % 250}:{1000 + n}")
        data[str(2000000 + n)] = [rec]
    return json.dumps(data).encode()


class FakeResp:
    def __init__(self, status, headers, payload: bytes, *, error=None):
        self.status_code, self.headers, self.payload, self.error = status, headers, payload, error
        self.closed = False

    def iter_content(self, n):
        for i in range(0, len(self.payload), n):
            yield self.payload[i:i + n]
        if self.error:
            raise self.error

    def close(self):
        self.closed = True


class RangeServer:
    """Serves `body` with ETag + Range support and breaks the stream on demand.

    cuts:   list of (absolute_offset, mode) consumed in order; mode "break" raises
            ChunkedEncodingError (with the URL in its message, like urllib3 does),
            mode "short" ends the stream cleanly but early.
    swap:   (request_number, new_body) - the file is regenerated before that request.
    """

    def __init__(self, body: bytes, *, etag=None, cuts=(), ignore_range=False, swap=None, on_get=None):
        self.body, self.cuts, self.ignore_range, self.swap = body, list(cuts), ignore_range, swap
        self.etag = etag if etag is not None else f'"{md5(body)}"'
        self.fixed_etag = etag is not None
        self.calls, self.on_get = [], on_get

    def get(self, url, headers=None, stream=None, timeout=None, allow_redirects=None):
        headers = dict(headers or {})
        self.calls.append((url, headers))
        if self.on_get:
            self.on_get(self)
        if self.swap and len(self.calls) == self.swap[0]:
            self.body = self.swap[1]
            if not self.fixed_etag:
                self.etag = f'"{md5(self.body)}"'
        size = len(self.body)
        m = re.match(r"bytes=(\d+)-$", headers.get("Range", ""))
        start = int(m.group(1)) if m and not self.ignore_range else 0
        if m and not self.ignore_range:
            if start >= size:
                return FakeResp(416, {"Content-Range": f"bytes */{size}"}, b"")
            status, hdrs = 206, {"Content-Range": f"bytes {start}-{size - 1}/{size}",
                                 "Content-Length": str(size - start)}
        else:
            status, hdrs = 200, {"Content-Length": str(size)}
        hdrs["ETag"] = self.etag
        end, error = size, None
        while self.cuts and self.cuts[0][0] <= start:
            self.cuts.pop(0)
        if self.cuts:
            end, mode = self.cuts.pop(0)
            if mode == "break":
                error = requests.exceptions.ChunkedEncodingError(
                    f"Connection broken: IncompleteRead({end - start} bytes read) url={url}")
        return FakeResp(status, hdrs, self.body[start:end], error=error)

    def close(self):
        pass


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "DATA_DIR", tmp_path)
    return tmp_path


def tf_cfg(**extra):
    return {"collectors": {"threatfox": {"url": URL_T, "days": window_days(), **extra}}}


def tmp_files(data_dir):
    d = data_dir / "tmp"
    return [p for p in d.rglob("*") if p.is_file()] if d.exists() else []


# ---------- download ----------

def test_resume_after_repeated_truncation(tmp_path):
    body = big_export()
    cuts = [(65536, "break"), (131072, "break"), (150000, "short"), (196608, "break"), (262144, "break")]
    srv = RangeServer(body, cuts=cuts)
    dest = tmp_path / "out.part"
    stats = download(srv, "https://x.example/f", dest, sleep=no_sleep)
    got = dest.read_bytes()
    assert got == body and md5(got) == md5(body)
    assert stats == {"bytes": len(body), "requests": 6, "resumes": 5, "restarts": 0, "md5_verified": True}
    ranges = [h.get("Range") for _, h in srv.calls]
    assert ranges == [None, "bytes=65536-", "bytes=131072-", "bytes=150000-", "bytes=196608-", "bytes=262144-"]
    assert all(h["Accept-Encoding"] == "identity" for _, h in srv.calls)


def test_etag_change_mid_download_restarts_from_zero(tmp_path):
    old, new = big_export(), big_export().replace(b"198.51.100.", b"192.0.2.")
    srv = RangeServer(old, cuts=[(50000, "break")], swap=(2, new))
    dest = tmp_path / "out.part"
    stats = download(srv, "https://x.example/f", dest, sleep=no_sleep)
    assert dest.read_bytes() == new
    assert stats["restarts"] == 1 and stats["md5_verified"]
    assert [h.get("Range") for _, h in srv.calls] == [None, "bytes=50000-", None]


def test_server_ignoring_range_restarts_cleanly(tmp_path):
    body = big_export()
    srv = RangeServer(body, cuts=[(70000, "break")], ignore_range=True)
    dest = tmp_path / "out.part"
    stats = download(srv, "https://x.example/f", dest, sleep=no_sleep)
    assert dest.read_bytes() == body and stats["restarts"] == 1


def test_md5_mismatch_fails(tmp_path):
    srv = RangeServer(big_export(), etag='"' + "0" * 32 + '"', cuts=[(65536, "break")])
    with pytest.raises(ThreatFoxError, match="MD5 mismatch"):
        download(srv, "https://x.example/f", tmp_path / "out.part", sleep=no_sleep)


def test_non_md5_etag_skips_hash_but_checks_size(tmp_path):
    body = big_export()
    srv = RangeServer(body, etag='W/"5f1-abc"', cuts=[(65536, "break")])
    dest = tmp_path / "out.part"
    stats = download(srv, "https://x.example/f", dest, sleep=no_sleep)
    assert dest.read_bytes() == body and stats["md5_verified"] is False


def test_request_cap(tmp_path):
    body = big_export()
    srv = RangeServer(body, cuts=[(i * 1000, "break") for i in range(1, 300)])
    with pytest.raises(ThreatFoxError, match="incomplete after 5 requests"):
        download(srv, "https://x.example/f", tmp_path / "out.part", max_requests=5, sleep=no_sleep)


def test_size_cap(tmp_path):
    with pytest.raises(ThreatFoxError, match="over the 1000 byte cap"):
        download(RangeServer(big_export()), "https://x.example/f", tmp_path / "o", max_bytes=1000, sleep=no_sleep)


def test_http_error_fails(tmp_path):
    class Srv(RangeServer):
        def get(self, url, **kw):
            return FakeResp(403, {}, b"forbidden")
    with pytest.raises(ThreatFoxError, match="HTTP 403"):
        download(Srv(b""), "https://x.example/f", tmp_path / "o", sleep=no_sleep)


# ---------- collector: temp files ----------

def test_collect_success_ingests_window_and_deletes_temp(conn, data_dir):
    body = fixture_text("threatfox.json").encode()
    seen_during = []
    srv = RangeServer(body, cuts=[(700, "break"), (1500, "break")],
                      on_get=lambda s: seen_during.append(len(tmp_files(data_dir))))
    out = threatfox.collect(conn, tf_cfg(), srv, {"ABUSECH_KEY": KEY}, sleep=no_sleep)
    assert out["new"] == 3 and out["in_window"] == 3 and out["total"] == 5
    assert out["bytes"] == len(body) and out["resumes"] == 2 and out["md5_verified"] is True
    assert seen_during and all(n == 1 for n in seen_during)  # streamed to disk under data/tmp/threatfox
    assert srv.calls[0][0] == URL_T.format(key=KEY)
    assert tmp_files(data_dir) == []
    assert KEY not in str(out)
    row = conn.execute("SELECT * FROM iocs WHERE id='threatfox:1500002'").fetchone()
    assert row["ioc"] == "hxxp://evil.invalid/payload.exe" and row["malware"] == "Lumma Stealer"
    # a second run dedupes
    assert threatfox.collect(conn, tf_cfg(), RangeServer(body), {"ABUSECH_KEY": KEY}, sleep=no_sleep)["new"] == 0


@pytest.mark.parametrize("srv", [
    lambda b: RangeServer(b, etag='"' + "f" * 32 + '"'),            # MD5 mismatch
    lambda b: RangeServer(b"{not json" + b[:100]),                  # invalid JSON
    lambda b: RangeServer(b, cuts=[(i * 50, "break") for i in range(1, 400)]),  # retry cap
])
def test_collect_failure_deletes_temp(conn, data_dir, srv):
    body = fixture_text("threatfox.json").encode()
    with pytest.raises(ThreatFoxError):
        threatfox.collect(conn, tf_cfg(max_requests=5), srv(body), {"ABUSECH_KEY": KEY}, sleep=no_sleep)
    assert tmp_files(data_dir) == []
    assert conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0] == 0


def test_skips_quietly_without_key(conn, data_dir):
    srv = RangeServer(b"{}")
    assert threatfox.collect(conn, {}, srv, {}) == {"skipped": "no ABUSECH_KEY"}
    assert srv.calls == []


def test_url_template_must_contain_key(conn, data_dir):
    with pytest.raises(ThreatFoxError, match="must contain"):
        threatfox.collect(conn, {"collectors": {"threatfox": {"url": "https://x.example/recent.json"}}},
                          RangeServer(b"{}"), {"ABUSECH_KEY": KEY})


# ---------- retention sweep ----------

def test_sweep_removes_only_stale_files(data_dir):
    d = data_dir / "tmp" / "threatfox"
    (d / "nested").mkdir(parents=True)
    old, old2, fresh = d / "recent-old.json.part", d / "nested" / "x", d / "recent-new.json.part"
    for p in (old, old2, fresh):
        p.write_text("x")
    stale = time.time() - 25 * 3600
    os.utime(old, (stale, stale))
    os.utime(old2, (stale, stale))
    os.utime(fresh, (time.time() - 23 * 3600,) * 2)
    assert cache.sweep(data_dir / "tmp", 24) == 2
    assert not old.exists() and not old2.exists() and not (d / "nested").exists()
    assert fresh.exists()


def test_collect_sweeps_with_configured_retention(conn, data_dir):
    d = data_dir / "tmp" / "other"
    d.mkdir(parents=True)
    f1, f2 = d / "a", d / "b"
    f1.write_text("x")
    f2.write_text("x")
    os.utime(f1, (time.time() - 3 * 3600,) * 2)
    # runs even when the key is missing, using cache_retention_hours from config
    threatfox.collect(conn, {"cache_retention_hours": 2}, RangeServer(b"{}"), {})
    assert not f1.exists() and f2.exists()


def test_sweep_does_not_follow_symlinks(data_dir, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "keep.txt"
    outside.write_text("x")
    os.utime(outside, (time.time() - 99 * 3600,) * 2)
    d = data_dir / "tmp"
    d.mkdir()
    (d / "link").symlink_to(outside.parent)
    cache.sweep(d, 1, now=time.time() + 10 * 3600)
    assert outside.exists()


def test_retention_config_default():
    assert C.load_config(C.ROOT / "nonexistent.yaml")["cache_retention_hours"] == 24
    assert cache.retention_hours({}) == 24 and cache.retention_hours({"cache_retention_hours": "6"}) == 6


# ---------- key redaction ----------

def test_failing_download_never_exposes_key(conn, data_dir, caplog, capsys):
    url = URL_T.format(key=KEY)

    class Leaky(RangeServer):
        """Every failure mode puts the full URL (with key) in the exception message."""

        def get(self, u, headers=None, **kw):
            self.calls.append((u, headers))
            n = len(self.calls)
            if n == 1:
                raise requests.exceptions.ConnectionError(
                    f"HTTPSConnectionPool(host='threatfox.example', port=443): Max retries exceeded with url: {u}")
            if n == 2:
                return FakeResp(200, {"Content-Length": "1000", "ETag": '"' + "a" * 32 + '"'}, b"{" * 10,
                                error=requests.exceptions.ChunkedEncodingError(f"broken while reading {u}"))
            raise requests.exceptions.InvalidURL(f"Invalid URL {u!r}: key {KEY}")

    caplog.set_level(logging.DEBUG)
    status = run._guarded(conn, "threatfox",
                          lambda: threatfox.collect(conn, tf_cfg(), Leaky(b""), {"ABUSECH_KEY": KEY}, sleep=no_sleep))
    assert "error" in status and "***" in status["error"]
    try:
        threatfox.collect(conn, tf_cfg(), Leaky(b""), {"ABUSECH_KEY": KEY}, sleep=no_sleep)
    except ThreatFoxError as exc:
        tb = "".join(traceback.format_exception(exc))
        assert exc.__cause__ is None and exc.__suppress_context__
    else:
        pytest.fail("expected ThreatFoxError")
    out = capsys.readouterr()
    for text in (caplog.text, str(status), tb, out.out, out.err):
        assert KEY not in text and KEY[:6] not in text
    assert url not in caplog.text
    assert "stream broke" in caplog.text and "request 1 failed (ConnectionError)" in caplog.text
    assert tmp_files(data_dir) == []


def test_redact_filter_scrubs_registered_key(caplog):
    threatfox.register_secret(KEY)
    rec = logging.LogRecord("threatwatch.x", logging.ERROR, __file__, 1, "fetch %s failed", (f"/x/{KEY}/y",), None)
    RedactFilter().filter(rec)
    assert rec.getMessage() == "fetch /x/***/y failed"


# ---------- ingest ----------

def test_ingest_filters_window_and_sanitises(conn):
    now = datetime(2026, 11, 21, 18, 0, tzinfo=timezone.utc)
    res = threatfox.ingest(conn, fixture_json("threatfox.json"), days=1, now=now)
    assert res == {"new": 3, "in_window": 3, "total": 5}
    assert conn.execute("SELECT COUNT(*) FROM iocs WHERE id IN ('threatfox:1400001','threatfox:1400002')").fetchone()[0] == 0
    r1 = conn.execute("SELECT * FROM iocs WHERE id='threatfox:1500001'").fetchone()
    assert json.loads(r1["tags"]) == ["Lumma", "stealer"] and r1["confidence"] == 100
    assert r1["reference"] == "https://example.invalid/report" and r1["seen"] == "2026-11-21 10:00:00"
    r3 = conn.execute("SELECT * FROM iocs WHERE id='threatfox:1500003'").fetchone()
    assert "<" not in r3["ioc"] and "<" not in r3["malware"] and r3["malware"] == "Injected Loader"
    assert r3["reference"] == "" and r3["confidence"] == 0 and json.loads(r3["tags"]) == ["a", "b"]


def test_ingest_rejects_non_export(conn):
    with pytest.raises(ThreatFoxError):
        threatfox.ingest(conn, {"query_status": "unknown_auth_key"})
    with pytest.raises(ThreatFoxError):
        threatfox.ingest(conn, ["not", "a", "dict"])

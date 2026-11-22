import json

import pytest

from threatwatch.collectors import attack, epss, ghsa, kev, nvd, rss, threatfox
from threatwatch.db import get_meta, loads

from conftest import FIX, fixture_json, fixture_text


class FakeResponse:
    def __init__(self, body: bytes, status=200):
        self.body, self.status_code = body, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, n):
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeSession:
    """Maps URL substrings to fixture bodies and records requests."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        for key, body in self.routes.items():
            if key in url:
                if isinstance(body, Exception):
                    raise body
                return FakeResponse(body if isinstance(body, bytes) else body.encode())
        return FakeResponse(b"not found", 404)


# ---------- KEV ----------

def test_kev_ingest_and_dedupe(conn):
    data = fixture_json("kev.json")
    assert kev.ingest(conn, data) == 3
    assert kev.ingest(conn, data) == 0  # deduped by CVE id
    row = conn.execute("SELECT * FROM kev WHERE cve_id='CVE-2026-1001'").fetchone()
    assert row["product"] == "nginx" and row["ransomware"] == "Known"


def test_kev_text_is_sanitised(conn):
    kev.ingest(conn, fixture_json("kev.json"))
    row = conn.execute("SELECT * FROM kev WHERE cve_id='CVE-2026-1002'").fetchone()
    assert "<b>" not in row["name"]
    # stored verbatim as inert text, never acted on
    assert "Ignore previous instructions" in row["description"]


def test_kev_collect_uses_config_url(conn):
    sess = FakeSession({"kev.example": fixture_text("kev.json")})
    out = kev.collect(conn, {"collectors": {"kev": {"url": "https://kev.example/feed.json"}}}, sess, {})
    assert out == {"new": 3}


# ---------- NVD ----------

def test_nvd_filters_by_cvss_and_prefers_v4(conn):
    assert nvd.ingest(conn, fixture_json("nvd.json"), 9.0) == 2
    ids = {r[0] for r in conn.execute("SELECT cve_id FROM cves")}
    assert ids == {"CVE-2026-2001", "CVE-2026-2003"}
    r = conn.execute("SELECT * FROM cves WHERE cve_id='CVE-2026-2003'").fetchone()
    assert r["cvss"] == 9.3  # v4.0 wins over v3.1
    r = conn.execute("SELECT * FROM cves WHERE cve_id='CVE-2026-2001'").fetchone()
    assert loads(r["cpes"]) == ["cpe:2.3:a:example:gateway:*:*:*:*:*:*:*:*"]
    assert loads(r["refs"]) == ["https://example.invalid/adv/1"]  # javascript: link dropped


def test_nvd_collect_window_and_api_key(conn, monkeypatch):
    monkeypatch.setattr(nvd.time, "sleep", lambda s: None)
    sess = FakeSession({"nvd.example": fixture_text("nvd.json")})
    cfg = {"collectors": {"nvd": {"url": "https://nvd.example/cves", "min_cvss": 9.0}}}
    out = nvd.collect(conn, cfg, sess, {"NVD_API_KEY": "k"})
    assert out["new"] == 2
    _, _, kw = sess.calls[0]
    assert kw["headers"] == {"apiKey": "k"} and "pubStartDate" in kw["params"]
    assert get_meta(conn, "nvd_last_end")


# ---------- GHSA ----------

def test_ghsa_parse_and_ingest(conn):
    rows = ghsa.parse_lines(fixture_text("ghsa.jsonl"))
    assert ghsa.ingest(conn, rows) == 2
    a = conn.execute("SELECT * FROM advisories WHERE ghsa_id='GHSA-aaaa-bbbb-cccc'").fetchone()
    assert a["cve_id"] == "CVE-2026-3001" and a["cvss"] == 9.1
    assert loads(a["packages"])[0] == {"ecosystem": "npm", "name": "leftpad-pro",
                                       "range": ">= 1.0.0, < 1.4.2", "fixed": "1.4.2"}
    b = conn.execute("SELECT * FROM advisories WHERE ghsa_id='GHSA-dddd-eeee-ffff'").fetchone()
    assert b["cve_id"] is None and b["cvss"] == 8.2  # highest of v3/v4


def test_ghsa_collect_calls_gh_per_severity(conn):
    calls = []

    def runner(args):
        calls.append(args)
        return fixture_text("ghsa.jsonl")

    out = ghsa.collect(conn, {"collectors": {"ghsa": {"severities": ["critical", "high"]}}}, None, {}, runner=runner)
    assert out["new"] == 2
    assert [a for c in calls for a in c if a.startswith("severity=")] == ["severity=critical", "severity=high"]
    assert all(c[:3] == ["-X", "GET", "/advisories"] for c in calls)


# ---------- EPSS ----------

def test_epss_scores_every_known_cve(conn):
    kev.ingest(conn, fixture_json("kev.json"))
    nvd.ingest(conn, fixture_json("nvd.json"), 9.0)
    assert epss.all_cves(conn) == {"CVE-2026-1001", "CVE-2026-1002", "CVE-2019-0001",
                                   "CVE-2026-2001", "CVE-2026-2003"}
    sess = FakeSession({"epss.example": fixture_text("epss.json")})
    out = epss.collect(conn, {"collectors": {"epss": {"url": "https://epss.example/v1"}}}, sess, {})
    assert out == {"updated": 2, "requested": 5}  # malformed row skipped
    assert conn.execute("SELECT epss FROM epss WHERE cve_id='CVE-2026-1001'").fetchone()[0] == pytest.approx(0.91234)
    # everything was just checked, so a second run requests nothing
    assert epss.collect(conn, {"collectors": {"epss": {"url": "https://epss.example/v1"}}}, sess, {})["requested"] == 0


# ---------- ThreatFox ----------

def test_threatfox_skips_quietly_without_key(conn):
    sess = FakeSession({})
    assert threatfox.collect(conn, {}, sess, {}) == {"skipped": "no ABUSECH_KEY"}
    assert sess.calls == []


def test_threatfox_ingest_with_key(conn):
    sess = FakeSession({"threatfox.example": fixture_text("threatfox.json")})
    out = threatfox.collect(conn, {"collectors": {"threatfox": {"url": "https://threatfox.example/api"}}},
                            sess, {"ABUSECH_KEY": "secret"})
    assert out == {"new": 2}
    method, _, kw = sess.calls[0]
    assert method == "POST" and kw["headers"]["Auth-Key"] == "secret"
    assert json.loads(kw["data"]) == {"query": "get_iocs", "days": 1}
    row = conn.execute("SELECT * FROM iocs WHERE id='threatfox:1500002'").fetchone()
    assert row["ioc"] == "hxxp://evil.invalid/payload.exe" and row["malware"] == "Lumma Stealer"


def test_threatfox_error_status_raises(conn):
    with pytest.raises(RuntimeError):
        threatfox.ingest(conn, {"query_status": "unknown_auth_key"})


# ---------- ATT&CK ----------

def test_attack_ingest_skips_revoked_and_deprecated(conn):
    stats = attack.ingest(conn, fixture_json("attack.json"))
    assert stats == {"groups": 2, "techniques": 1, "software": 1, "uses": 2}
    g = conn.execute("SELECT * FROM attack_groups WHERE attack_id='G0007'").fetchone()
    assert "Fancy Bear" in loads(g["aliases"])


def test_attack_refresh_is_weekly(conn):
    sess = FakeSession({"attack.example": fixture_text("attack.json")})
    cfg = {"collectors": {"attack": {"url": "https://attack.example/b.json", "refresh_days": 7}}}
    assert attack.collect(conn, cfg, sess, {})["groups"] == 2
    assert "skipped" in attack.collect(conn, cfg, sess, {})
    assert len(sess.calls) == 1


def test_attack_empty_bundle_keeps_old_data(conn):
    attack.ingest(conn, fixture_json("attack.json"))
    with pytest.raises(ValueError):
        attack.ingest(conn, {"objects": []})


# ---------- RSS ----------

def test_rss_ingest_sanitises_and_extracts_cves(conn):
    assert rss.ingest(conn, "Example", (FIX / "rss.xml").read_bytes()) == 4
    rows = {r["link"]: r for r in conn.execute("SELECT * FROM news")}
    a1 = rows["https://news.example.invalid/a1"]
    assert loads(a1["cves"]) == ["CVE-2026-1001"]
    assert "<" not in a1["summary"] and "alert(1)" not in a1["summary"]
    assert a1["published"].startswith("2026-11-20T10:00")
    a2 = rows["https://news.example.invalid/a2"]
    assert "\x07" not in a2["summary"]
    assert "" in rows  # javascript: link is dropped, item kept as text only
    assert rss.ingest(conn, "Example", (FIX / "rss.xml").read_bytes()) == 0


def test_rss_feeds_fail_independently(conn):
    cfg = {"feeds": [{"name": "Broken", "url": "https://broken.example/feed"},
                     {"name": "Good", "url": "https://good.example/feed"}]}
    sess = FakeSession({"broken.example": ConnectionError("boom"), "good.example": (FIX / "rss.xml").read_bytes()})
    out = rss.collect(conn, cfg, sess, {})
    assert out["new"] == 4 and out["feeds"] == 1
    assert out["errors"][0].startswith("Broken:")

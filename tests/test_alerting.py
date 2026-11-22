"""Match-only wake for the normal run, and the daily digest of unmatched items."""
import json
from datetime import datetime, timezone

import pytest

from threatwatch import cli, config as C, run
from threatwatch.collectors import rss

from conftest import FIX
from test_pipeline import load_all

NOW = datetime(2026, 11, 20, 20, 0, tzinfo=timezone.utc)  # digest window: 11-19 20:00 .. 11-20 20:00
UNMATCHED = {"CVE-2026-1002", "CVE-2026-2001", "CVE-2026-2003"}
DIGEST_KW = ["zero-day", "actively exploited", "exploited in the wild", "supply chain", "ransomware"]


@pytest.fixture
def dcfg(cfg):
    cfg["thresholds"]["max_item_age_days"] = 14
    cfg.update(digest_hours=24, digest_max=15, digest_keywords=DIGEST_KW)
    return cfg


@pytest.fixture
def loaded(conn, dcfg, osv_report):
    load_all(conn, dcfg, osv_report)
    rss.ingest(conn, "Digest News", (FIX / "digest_rss.xml").read_bytes())
    # Pin "first stored" times so only the items' own dates decide the window.
    for table in ("kev", "cves", "advisories", "news"):
        conn.execute(f"UPDATE {table} SET first_seen='2026-11-19T00:00:00+00:00'")
    conn.execute("UPDATE epss SET epss=0.5 WHERE cve_id='CVE-2026-2001'")
    conn.commit()
    return conn


@pytest.fixture
def main_env(conn, dcfg, monkeypatch, tmp_path):
    monkeypatch.setattr(run, "connect", lambda p: conn)
    monkeypatch.setattr(run, "setup_logging", lambda *a, **k: None)
    monkeypatch.setattr(C, "load_config", lambda *a: dcfg)
    monkeypatch.setattr(C, "load_secrets", lambda: {})
    monkeypatch.setattr(C, "LATEST_PATH", tmp_path / "latest.json")
    monkeypatch.setattr(C, "DIGEST_PATH", tmp_path / "digest.json")
    return tmp_path


def last_json(capsys):
    return json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def reported(conn):
    return {r[0] for r in conn.execute("SELECT item_id FROM reported")}


# ---------- match-only wake ----------

def test_wake_only_on_match_and_unmatched_not_marked(loaded, main_env, capsys):
    assert run.main(["--no-collect"]) == 0
    out = last_json(capsys)
    assert out["wakeAgent"] is True and "UNTRUSTED" in out["notice"]
    assert out["items"] and all(run.is_matched(i) for i in out["items"])
    ids = {i["id"] for i in out["items"]}
    assert not ids & UNMATCHED and {"CVE-2026-1001", "CVE-2026-3001"} <= ids
    assert json.loads((main_env / "latest.json").read_text()) == out
    rep = reported(loaded)
    assert "CVE-2026-1001" in rep and not rep & UNMATCHED  # unmatched stay unreported for the digest
    # Nothing new matches now: the last line is exactly wakeAgent false.
    assert run.main(["--no-collect"]) == 0
    assert last_json(capsys) == {"wakeAgent": False}
    assert not reported(loaded) & UNMATCHED


def test_only_unmatched_high_signal_does_not_wake(conn, dcfg, main_env, capsys):
    from threatwatch.collectors import nvd
    from conftest import fixture_json
    nvd.ingest(conn, fixture_json("nvd.json"), 9.0)  # CVSS 9.8 / 9.3, no repos registered
    conn.commit()
    flagged, _ = run.high_signal(conn, dcfg)
    assert {i["id"] for i in flagged} >= {"CVE-2026-2001"}
    assert run.main(["--no-collect"]) == 0
    assert last_json(capsys) == {"wakeAgent": False}
    assert reported(conn) == set()


def test_new_osv_finding_wakes(loaded, dcfg, osv_report, main_env, capsys):
    run.main(["--no-collect"])
    capsys.readouterr()
    osv_report["results"][1]["packages"][1]["vulnerabilities"] = [{"id": "GHSA-dddd-eeee-ffff", "aliases": [],
        "summary": "SSRF", "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.9.0"}]}]}]}]
    run.scan_repos(loaded, dcfg, scanner=lambda p: osv_report)
    run.main(["--no-collect"])
    out = last_json(capsys)
    assert out["wakeAgent"] is True and [i["id"] for i in out["items"]] == ["GHSA-dddd-eeee-ffff"]
    assert any(r["match"] == "osv-scanner" for r in out["items"][0]["match"]["results"])


def test_dry_run_marks_nothing(loaded, main_env, capsys):
    run.main(["--no-collect", "--dry-run"])
    assert last_json(capsys)["wakeAgent"] is True and reported(loaded) == set()


# ---------- digest ----------

def test_digest_grouping_and_ranking(loaded, dcfg):
    items, remaining = run.digest(loaded, dcfg, NOW)
    assert remaining == 0
    assert [i["id"] for i in items][:2] == ["CVE-2026-1002", "CVE-2026-2001"]
    by_id = {i["id"]: i for i in items}
    # KEV + two news posts about the same CVE are one item
    k = by_id["CVE-2026-1002"]
    assert k["sources"] == ["kev", "Digest News"] and k["cves"] == ["CVE-2026-1002"]
    assert k["reasons"] == ["kev", "keyword:ransomware"] and k["kev_added"] == "2026-11-19"
    assert set(k["links"]) >= {"https://digest.example.invalid/d1", "https://digest.example.invalid/d2"}
    assert k["actors"] == ["APT28 (G0007)"] and k["description"]
    keys = k["_digest_keys"]
    assert keys[0] == "CVE-2026-1002" and len(keys) == 3 and all(x.startswith("news:") for x in keys[1:])
    # CVSS >= 9 with EPSS >= threshold
    assert by_id["CVE-2026-2001"]["reasons"] == ["cvss>=9.0+epss>=0.3"]
    # CVE-less duplicates merged by headline; actor detected
    w = next(i for i in items if "WidgetCMS" in i["title"])
    assert len(w["links"]) == 2 and w["actors"] == ["Scattered Spider (G1015)"]
    assert "keyword:zero-day" in w["reasons"] and "keyword:exploited in the wild" in w["reasons"]
    assert len(items) == 3
    # excluded: repo matches (CVE-2026-1001 + its article, leftpad-pro article), CVSS 9.3 with no EPSS,
    # no-keyword roundup, story outside the window, KEV entry from 2021
    titles = " ".join(i["title"] for i in items)
    assert "CVE-2026-1001" not in by_id and "leftpad" not in titles and "CVE-2026-2003" not in by_id
    assert "roundup" not in titles and "Old ransomware" not in titles and "CVE-2019-0001" not in by_id


def test_digest_roundup_feeds_each_item_without_cross_listing(loaded, dcfg):
    loaded.execute("INSERT INTO news(id, feed, title, link, summary, published, cves, first_seen) VALUES "
                   "('r1','Roundup','CISA adds CVE-2026-1002 and CVE-2026-2001 after active exploitation',"
                   "'https://x.invalid/r1','','2026-11-20T18:00:00+00:00',"
                   "'[\"CVE-2026-1002\", \"CVE-2026-2001\"]','2026-11-20T18:00:00+00:00')")
    by_id = {i["id"]: i for i in run.digest(loaded, dcfg, NOW)[0]}
    for cve in ("CVE-2026-1002", "CVE-2026-2001"):
        assert by_id[cve]["cves"] == [cve] and "https://x.invalid/r1" in by_id[cve]["links"]
        assert "Roundup" in by_id[cve]["sources"]


def test_digest_untrusted_text_and_notice(loaded, dcfg):
    out = run.build_digest_output(*run.digest(loaded, dcfg, NOW), 24)
    assert out["wakeAgent"] is True and "UNTRUSTED" in out["notice"] and out["count"] == 3
    assert all(not k.startswith("_") for i in out["items"] for k in i)
    assert all("\n" not in i["description"] for i in out["items"])


def test_digest_cap_and_no_repeat(loaded, dcfg):
    dcfg["digest_max"] = 2
    items, remaining = run.digest(loaded, dcfg, NOW)
    assert len(items) == 2 and remaining == 1
    run.mark_digested(loaded, items)
    items2, remaining2 = run.digest(loaded, dcfg, NOW)
    assert [i["title"] for i in items2] == ["WidgetCMS zero-day exploited in the wild"] and remaining2 == 0
    run.mark_digested(loaded, items2)
    # a new article about an already digested CVE does not bring it back
    loaded.execute("INSERT INTO news(id, feed, title, link, summary, published, cves, first_seen) VALUES "
                   "('d9','Other','More ransomware hits via CVE-2026-1002','https://x.invalid/9','',"
                   "'2026-11-20T19:00:00+00:00','[\"CVE-2026-1002\"]','2026-11-20T19:00:00+00:00')")
    assert run.digest(loaded, dcfg, NOW) == ([], 0)
    assert run.build_digest_output([], 0, 24) == {"wakeAgent": False}
    # digest marks never touch the match run's reported table
    assert reported(loaded) == set()


def test_digest_main_dry_run_and_file(loaded, dcfg, main_env, capsys, monkeypatch):
    real = run.digest
    monkeypatch.setattr(run, "digest", lambda conn, cfg, now=None: real(conn, cfg, NOW))
    assert run.main(["--digest", "--dry-run"]) == 0
    out = last_json(capsys)
    assert out["wakeAgent"] is True and out["kind"] == "digest" and out["count"] == 3
    assert json.loads((main_env / "digest.json").read_text()) == out
    assert loaded.execute("SELECT COUNT(*) FROM digested").fetchone()[0] == 0
    run.main(["--digest"])
    assert last_json(capsys)["count"] == 3
    assert loaded.execute("SELECT COUNT(*) FROM digested").fetchone()[0] > 0
    run.main(["--digest"])
    assert last_json(capsys) == {"wakeAgent": False}
    assert json.loads((main_env / "digest.json").read_text()) == {"wakeAgent": False}


def test_digest_does_not_collect_by_default(loaded, main_env, capsys, monkeypatch):
    monkeypatch.setattr(run, "run_collectors", lambda *a, **k: pytest.fail("collected"))
    run.main(["--digest", "--dry-run"])
    assert "wakeAgent" in last_json(capsys)


def test_digest_empty_window(conn, dcfg, main_env, capsys):
    assert run.main(["--digest"]) == 0
    assert last_json(capsys) == {"wakeAgent": False}


def test_tw_digest(loaded, dcfg, main_env, capsys, monkeypatch):
    real = run.digest
    monkeypatch.setattr(run, "digest", lambda conn, cfg, now=None: real(conn, cfg, NOW))
    monkeypatch.setattr(cli, "connect", lambda p: loaded)
    monkeypatch.setattr(cli, "setup_logging", lambda *a, **k: None)
    assert cli.main(["digest", "--dry-run"]) == 0
    assert last_json(capsys)["count"] == 3
    assert loaded.execute("SELECT COUNT(*) FROM digested").fetchone()[0] == 0


def test_digest_fresh_db_does_not_dump_old_items(loaded, dcfg):
    # Everything first stored "now": only items dated within ~2 windows qualify.
    for table in ("kev", "cves", "advisories", "news"):
        loaded.execute(f"UPDATE {table} SET first_seen='2026-11-23T10:00:00+00:00'")
    later = datetime(2026, 11, 23, 12, tzinfo=timezone.utc)
    assert run.digest(loaded, dcfg, later) == ([], 0)  # all fixture items are from 11-19/20
    loaded.execute("UPDATE kev SET date_added='2026-11-22' WHERE cve_id='CVE-2026-1002'")
    assert [i["id"] for i in run.digest(loaded, dcfg, later)[0]] == ["CVE-2026-1002"]


def test_in_window_date_only_covers_day():
    cutoff = datetime(2026, 11, 20, 6, tzinfo=timezone.utc)
    age = datetime(2026, 11, 1, tzinfo=timezone.utc)
    assert run.in_window("2026-11-20", None, cutoff, age)
    assert not run.in_window("2026-11-19", "2026-11-19T00:00:00+00:00", cutoff, age)
    assert run.in_window("2026-11-19", "2026-11-20T07:00:00+00:00", cutoff, age)  # stored late
    assert not run.in_window("2021-01-01", "2026-11-20T07:00:00+00:00", cutoff, age)  # too old

import json
from pathlib import Path

from threatwatch import actors, cli, run
from threatwatch.collectors import attack, epss, ghsa, kev, nvd, rss, threatfox
from threatwatch.util import clean_text

from conftest import FIX, fixture_json, fixture_text


def load_all(conn, cfg, osv_report):
    kev.ingest(conn, fixture_json("kev.json"))
    nvd.ingest(conn, fixture_json("nvd.json"), 9.0)
    ghsa.ingest(conn, ghsa.parse_lines(fixture_text("ghsa.jsonl")))
    epss.ingest(conn, fixture_json("epss.json"))
    threatfox.ingest(conn, fixture_json("threatfox.json"), days=36500)
    attack.ingest(conn, fixture_json("attack.json"))
    rss.ingest(conn, "Example", (FIX / "rss.xml").read_bytes())
    run.scan_repos(conn, cfg, scanner=lambda p: osv_report)
    conn.commit()


def test_high_signal_rules(conn, cfg, osv_report):
    load_all(conn, cfg, osv_report)
    items, remaining = run.high_signal(conn, cfg)
    by_id = {i["id"]: i for i in items}
    assert remaining == 0
    # KEV + EPSS, ransomware, mapped to nginx in the repo profile
    k = by_id["CVE-2026-1001"]
    assert k["reasons"][:2] == ["kev", "epss>=0.3"] and k["kev"]["ransomware"] == "Known"
    assert k["match"]["results"][0]["components"] == ["nginx"]
    assert by_id["CVE-2026-1002"]["reasons"] == ["kev"]
    assert "CVE-2019-0001" not in by_id  # added to KEV in 2021: too old to be new
    assert by_id["CVE-2026-2001"]["reasons"] == ["cvss>=9.0"]
    # GHSA critical with an osv finding in the repo
    assert by_id["CVE-2026-3001"]["reasons"] == ["cvss>=9.0", "dependency-match"]
    # GHSA high (8.2) that is only high signal because it matches a dependency range
    assert by_id["GHSA-dddd-eeee-ffff"]["reasons"] == ["dependency-match"]
    # moderate dev-only osv finding rolled up per package
    dep = by_id["dep:demo-repo:npm:devtool@2.0.0"]
    assert dep["kind"] == "dependency" and dep["scope"] == "dev"
    # news: keyword + actor + CVE match; supply-chain article naming our dependency
    news = [i for i in items if i["kind"] == "news"]
    assert len(news) == 2  # quarterly report and link-less item have no keyword
    a1 = next(n for n in news if "APT28" in n["title"])
    assert "keyword:zero-day" in a1["reasons"] and "keyword:actively exploited" in a1["reasons"]
    assert {a.get("name") for a in a1["actors"]} == {"APT28"}
    assert a1["match"]["results"][0]["via"] == "CVE-2026-1001"
    a2 = next(n for n in news if "leftpad-pro" in n["title"])
    assert "dependency-match" in a2["reasons"] and "keyword:supply chain" in a2["reasons"]
    assert a2["iocs"] == [{"malware": "Lumma Stealer", "threatfox_iocs": 2}]


def test_output_reported_once_and_wake_false(conn, cfg, osv_report):
    load_all(conn, cfg, osv_report)
    items, remaining = run.high_signal(conn, cfg)
    out = run.build_output(items, remaining, {})
    assert out["wakeAgent"] is True and out["count"] == len(items) and "UNTRUSTED" in out["notice"]
    assert all(not k.startswith("_") for i in out["items"] for k in i)
    run.mark_reported(conn, items)
    items2, _ = run.high_signal(conn, cfg)
    assert items2 == []
    assert run.build_output(items2, 0, {}) == {"wakeAgent": False}


def test_new_finding_realerts_reported_vuln(conn, cfg, osv_report):
    load_all(conn, cfg, osv_report)
    run.mark_reported(conn, run.high_signal(conn, cfg)[0])
    osv_report["results"][1]["packages"][1]["vulnerabilities"] = [{"id": "GHSA-dddd-eeee-ffff", "aliases": [],
        "summary": "SSRF", "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.9.0"}]}]}]}]
    run.scan_repos(conn, cfg, scanner=lambda p: osv_report)
    items, _ = run.high_signal(conn, cfg)
    assert [i["id"] for i in items] == ["GHSA-dddd-eeee-ffff"]


def test_max_output_and_quota(conn, cfg, osv_report):
    load_all(conn, cfg, osv_report)
    cfg["thresholds"]["max_output"] = 3
    items, remaining = run.high_signal(conn, cfg)
    assert len(items) == 3 and remaining > 0
    assert len({i["kind"] for i in items}) == 3  # vuln, dependency and news each get a slot


def test_collector_failure_is_isolated(conn, cfg, monkeypatch, osv_report):
    def boom(*a, **k):
        raise ConnectionError("network down")
    monkeypatch.setattr(kev, "collect", boom)
    monkeypatch.setattr(nvd, "collect", lambda *a: {"new": 0})
    for m in (ghsa, threatfox, attack, rss, epss):
        monkeypatch.setattr(m, "collect", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(run, "scan_repos", lambda c, cfg: {})
    status = run.run_collectors(conn, cfg, {})
    assert status["kev"]["error"].startswith("ConnectionError")
    assert status["nvd"] == {"new": 0} and status["epss"] == {"ok": True}


def test_keyword_matching():
    kws = ["zero-day", "RCE", "supply chain"]
    assert run.keyword_hits("New zero day in X", kws) == ["zero-day"]
    assert run.keyword_hits("Zeroday", kws) == ["zero-day"]
    assert run.keyword_hits("Pre-auth RCE flaw", kws) == ["RCE"]
    assert run.keyword_hits("source code", kws) == []
    assert run.keyword_hits("supply-chain attack", kws) == ["supply chain"]


def test_clean_text_strips_markup_and_controls():
    assert clean_text("<p>a&amp;b</p>\x00‮<script>x</script>") == "a&b x"
    assert len(clean_text("x" * 5000, 100)) == 100


def test_actor_lookup(conn):
    attack.ingest(conn, fixture_json("attack.json"))
    info = actors.actor_info(conn, "fancy bear")
    assert info["attack_id"] == "G0007"
    assert info["techniques"] == [{"id": "T1566", "name": "Phishing", "tactics": ["initial-access"]}]
    assert info["software"] == [{"id": "S0161", "name": "X-Agent", "type": "malware"}]
    assert actors.actor_info(conn, "G1015")["name"] == "Scattered Spider"
    assert "error" in actors.actor_info(conn, "nobody")
    found = actors.detect(conn, "Sofacy deployed CHOPSTICK; spider webs are not actors")
    assert {"name": "APT28", "attack_id": "G0007", "matched": "Sofacy"} in found
    assert any(f.get("software") == "X-Agent" and f["used_by"] == ["APT28 (G0007)"] for f in found)


def test_lowercase_utility_software_not_detected(conn):
    bundle = fixture_json("attack.json")
    bundle["objects"].append({"type": "tool", "id": "tool--9", "name": "route",
                              "external_references": [{"source_name": "mitre-attack", "external_id": "S0103"}]})
    attack.ingest(conn, bundle)
    assert actors.detect(conn, "attackers can route requests to the admin panel") == []


def test_repo_add_preserves_config_comments(tmp_path):
    cfgfile = tmp_path / "config.yaml"
    cfgfile.write_text("# top comment\nthresholds:\n  cvss: 9.0\n\nrepos:\n  - path: /a\n    note: one\n\n# tail\n")
    newrepo = tmp_path / "b"
    newrepo.mkdir()
    assert cli.add_repo_to_config(str(newrepo), 'two "quoted"', cfgfile) is True
    assert cli.add_repo_to_config(str(newrepo), "again", cfgfile) is False
    text = cfgfile.read_text()
    assert "# top comment" in text and "# tail" in text
    import yaml
    repos = yaml.safe_load(text)["repos"]
    assert [str(Path(r["path"]).expanduser()) for r in repos] == ["/a", str(newrepo)] and repos[1]["note"] == 'two "quoted"'


def test_cli_match_json(conn, cfg, osv_report, monkeypatch, capsys):
    load_all(conn, cfg, osv_report)
    monkeypatch.setattr(cli, "connect", lambda p: conn)
    monkeypatch.setattr(cli, "setup_logging", lambda *a, **k: None)
    assert cli.main(["match", "CVE-2026-3001", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["fixed"] == "1.4.2"

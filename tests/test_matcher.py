from threatwatch import matcher, registry, versions
from threatwatch.collectors import ghsa, kev

from conftest import fixture_json, fixture_text


def _setup(conn, cfg, osv_report):
    registry.sync_repos(conn, cfg)
    res = registry.refresh_repo(conn, "demo-repo", cfg["repos"][0]["path"], scanner=lambda p: osv_report)
    conn.commit()
    return res


def test_versions():
    assert versions.compare("1.10.0", "1.9.9") == 1
    assert versions.compare("2.0.0-rc.1", "2.0.0") == -1
    assert versions.in_range("1.3.0", ">= 1.0.0, < 1.4.2", "npm") is True
    assert versions.in_range("1.4.2", ">= 1.0.0, < 1.4.2", "npm") is False
    assert versions.in_range("0.115.*", "< 1.0") is None  # unpinned: unknown
    assert versions.in_range("2.0", "= 2.0.0") is True
    assert versions.pick_fixed("1.3.0", ["2.0.5", "1.4.2"], "npm") == "1.4.2"
    assert versions.pick_fixed("2.0.1", ["2.0.5", "1.4.2"], "npm") == "2.0.5"


def test_osv_parse_lines_and_scope(conn, cfg, osv_report):
    res = _setup(conn, cfg, osv_report)
    assert res["packages"] == 4 and res["findings"] == 2 and len(res["new_findings"]) == 2
    f = {r["package"]: r for r in conn.execute("SELECT * FROM findings")}
    assert f["leftpad-pro"]["vuln_id"] == "GHSA-aaaa-bbbb-cccc"
    assert f["leftpad-pro"]["fixed"] == "1.4.2"
    assert f["leftpad-pro"]["line"] == 8  # "node_modules/leftpad-pro": { in package-lock.json
    assert f["devtool"]["scope"] == "dev"
    pk = {r["name"]: r for r in conn.execute("SELECT * FROM repo_packages")}
    assert pk["fastapi"]["version"] == "0.115.*" and pk["fastapi"]["line"] == 1
    assert pk["requests-toolkit"]["line"] == 2


def test_rescan_resolves_fixed_findings(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    osv_report["results"][0]["packages"] = osv_report["results"][0]["packages"][:1]  # devtool fixed
    res = registry.refresh_repo(conn, "demo-repo", cfg["repos"][0]["path"], scanner=lambda p: osv_report)
    assert res["new_findings"] == []
    status = {r["package"]: r["status"] for r in conn.execute("SELECT package, status FROM findings")}
    assert status == {"leftpad-pro": "open", "devtool": "resolved"}


def test_scan_that_sees_no_packages_leaves_findings_open(conn, cfg, osv_report):
    """osv-scanner exit 128 ("No package sources found") must not resolve every finding."""
    import pytest
    from threatwatch import run
    _setup(conn, cfg, osv_report)
    with pytest.raises(RuntimeError, match="found no packages"):
        registry.refresh_repo(conn, "demo-repo", cfg["repos"][0]["path"], scanner=lambda p: {"results": []})
    status = {r["package"]: r["status"] for r in conn.execute("SELECT package, status FROM findings")}
    assert set(status.values()) == {"open"}
    # In a pipeline run it is an isolated collector error, not a crash.
    out = run.scan_repos(conn, cfg, scanner=lambda p: {"results": []})
    assert "found no packages" in out["demo-repo"]["error"]
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE status='open'").fetchone()[0] == len(status)


def test_profile(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    import json
    p = json.loads(conn.execute("SELECT profile FROM repos").fetchone()[0])
    assert p["languages"] == {"Python": 1, "TypeScript": 1}
    assert {i["image"] for i in p["docker_images"]} == {"python:3.12-slim", "node:22-alpine",
                                                        "nginx:1.27-alpine", "postgres:16"}
    assert p["web_servers"] == [{"type": "nginx", "file": "frontend/nginx.conf"}]
    assert "docker-compose" in p["infra"] and "docker" in p["infra"]
    assert any(x.startswith("127.0.0.1:8000:8000") for x in p["exposed_ports"])
    assert any(x.startswith("80 (frontend/nginx.conf)") for x in p["exposed_ports"])
    assert "FastAPI 0.115.*" in p["frameworks"]
    assert len(p["dependencies"]) == 4
    assert registry.components(p) >= {"nginx", "python", "postgres", "node", "fastapi"}


def test_profile_rebuilt_only_when_head_changes(conn, cfg, osv_report, monkeypatch):
    monkeypatch.setattr(registry, "git_head", lambda p: "abc")
    assert _setup(conn, cfg, osv_report)["profile_rebuilt"] is True
    assert _setup(conn, cfg, osv_report)["profile_rebuilt"] is False
    monkeypatch.setattr(registry, "git_head", lambda p: "def")
    assert _setup(conn, cfg, osv_report)["profile_rebuilt"] is True


def test_match_cve_via_osv_finding(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    m = matcher.match(conn, "CVE-2026-3001")
    assert m["affected"]
    r = m["results"][0]
    assert (r["repo"], r["package"], r["version"], r["fixed"]) == ("demo-repo", "leftpad-pro", "1.3.0", "1.4.2")
    assert (r["lockfile"], r["line"], r["match"]) == ("frontend/package-lock.json", 8, "osv-scanner")
    assert "npm install leftpad-pro@^1.4.2" in r["remediation"]


def test_match_ghsa_range_without_osv_finding(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    ghsa.ingest(conn, ghsa.parse_lines(fixture_text("ghsa.jsonl")))
    m = matcher.match(conn, "GHSA-dddd-eeee-ffff")  # pip/requests-toolkit < 0.9.0, we have 0.8.1
    assert [(r["package"], r["version"], r["fixed"], r["match"]) for r in m["results"]] == \
        [("requests-toolkit", "0.8.1", "0.9.0", "advisory-range")]
    assert m["results"][0]["line"] == 2
    assert "requests-toolkit>=0.9.0" in m["results"][0]["remediation"]


def test_match_kev_product_against_profile(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    kev.ingest(conn, fixture_json("kev.json"))
    m = matcher.match(conn, "CVE-2026-1001")  # KEV product "nginx"
    assert m["results"][0]["match"] == "infra (product name)"
    assert m["results"][0]["components"] == ["nginx"]
    assert not matcher.match(conn, "CVE-2026-1002")["affected"]


def test_match_package_and_component(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    m = matcher.match(conn, "leftpad-pro")
    assert m["results"][0]["open_vulns"] == ["GHSA-aaaa-bbbb-cccc"] and m["results"][0]["fixed"] == "1.4.2"
    assert matcher.match(conn, "npm:leftpad-pro@1.3.0")["affected"]
    assert not matcher.match(conn, "pypi:leftpad-pro")["affected"]
    dev = matcher.match(conn, "devtool")["results"][0]
    assert dev["scope"] == "dev" and "dev-only" in dev["remediation"]
    ng = matcher.match(conn, "nginx")["results"]
    assert {r["match"] for r in ng} == {"docker-image", "web-server-config"}
    assert not matcher.match(conn, "not-a-dependency")["affected"]


def test_mentioned_packages_needs_ecosystem_context(conn, cfg, osv_report):
    _setup(conn, cfg, osv_report)
    assert matcher.mentioned_packages(conn, "Malicious leftpad-pro release on npm")[0]["package"] == "leftpad-pro"
    assert matcher.mentioned_packages(conn, "leftpad-pro weather report") == []

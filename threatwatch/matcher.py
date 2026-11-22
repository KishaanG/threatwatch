"""Map a vulnerability ID or package name to affected repos, with remediation."""
from __future__ import annotations

import re
from pathlib import Path

from .db import loads
from .registry import components
from .versions import in_range, key as vkey

VULN_ID_RE = re.compile(r"^(CVE-\d{4}-\d+|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|"
                        r"GO-\d{4}-\d+|RUSTSEC-\d{4}-\d+|OSV-\d{4}-\d+|MAL-\d{4}-\d+|[A-Z]+-\d{4}-[\w-]+)$", re.I)
ECOSYSTEM_ALIASES = {"pip": "PyPI", "pypi": "PyPI", "python": "PyPI", "npm": "npm", "node": "npm",
                     "go": "Go", "golang": "Go", "cargo": "crates.io", "rust": "crates.io", "crates.io": "crates.io",
                     "gem": "RubyGems", "rubygems": "RubyGems", "maven": "Maven", "nuget": "NuGet",
                     "composer": "Packagist", "packagist": "Packagist"}


def is_vuln_id(q: str) -> bool:
    return bool(VULN_ID_RE.match(q.strip()))


def remediation(ecosystem: str, package: str, version: str, fixed: str, lockfile: str) -> str:
    lf = Path(lockfile).name if lockfile else ""
    if not fixed:
        return (f"No fixed version published for {package}; check the advisory for mitigations, "
                f"consider removing or replacing {package} in {lf or 'the manifest'}.")
    cmd = {
        "npm": f"npm install {package}@^{fixed}" if lf != "yarn.lock" else f"yarn upgrade {package}@^{fixed}",
        "PyPI": f"set {package}>={fixed} in {lf}" if lf.endswith(".txt") else f"pip install '{package}>={fixed}'",
        "Go": f"go get {package}@v{fixed.lstrip('v')} && go mod tidy",
        "crates.io": f"cargo update -p {package} --precise {fixed}",
        "RubyGems": f"bundle update {package}",
        "Packagist": f"composer require {package}:^{fixed}",
    }.get(ecosystem, f"upgrade {package} to {fixed}")
    if ecosystem == "npm" and lf == "package-lock.json":
        cmd += " (or add an `overrides` entry if it is a transitive dependency)"
    return f"Upgrade {package} {version or '?'} -> {fixed} in {lockfile or lf}: {cmd}"


def _result(repo_rows, r: dict) -> dict:
    root = repo_rows.get(r["repo"], {}).get("path", "")
    lf = r.get("lockfile") or ""
    rel = str(Path(lf).relative_to(root)) if root and lf.startswith(root + "/") else lf
    r["lockfile"] = rel
    r["remediation"] = r.get("remediation") or remediation(r.get("ecosystem", ""), r.get("package", ""),
                                                           r.get("version", ""), r.get("fixed", ""), rel)
    return r


def _repos(conn) -> dict:
    return {row["name"]: {"path": row["path"], "note": row["note"], "profile": loads(row["profile"], {})}
            for row in conn.execute("SELECT name, path, note, profile FROM repos")}


def _aliases_of(conn, vid: str) -> set[str]:
    ids = {vid}
    for row in conn.execute("SELECT ghsa_id, cve_id FROM advisories WHERE ghsa_id=? OR cve_id=?", (vid, vid)):
        ids |= {x for x in (row["ghsa_id"], row["cve_id"]) if x}
    return ids


def match_vuln(conn, vid: str) -> dict:
    vid = vid.strip().upper() if not vid.upper().startswith("GHSA-") else "GHSA-" + vid.strip()[5:].lower()
    repos = _repos(conn)
    ids = _aliases_of(conn, vid)
    results, seen = [], set()

    # 1. osv-scanner findings (authoritative: exact installed version)
    for f in conn.execute("SELECT * FROM findings WHERE status='open'"):
        aliases = set(loads(f["aliases"], [])) | {f["vuln_id"]}
        norm = {a.upper() if not a.startswith("GHSA-") else a for a in aliases}
        if not (ids & norm or vid in norm):
            continue
        key = (f["repo"], f["package"], f["version"], f["lockfile"])
        seen.add(key)
        results.append(_result(repos, {
            "repo": f["repo"], "match": "osv-scanner", "ecosystem": f["ecosystem"], "package": f["package"],
            "version": f["version"], "fixed": f["fixed"], "lockfile": f["lockfile"], "line": f["line"],
            "vuln_id": f["vuln_id"]}))

    # 2. GHSA advisory ranges vs our dependency list (catches advisories newer than osv's index)
    for adv in conn.execute("SELECT * FROM advisories WHERE ghsa_id IN ({0}) OR cve_id IN ({0})".format(
            ",".join("?" * len(ids))), [*ids, *ids]):
        for pkg in loads(adv["packages"], []):
            eco = pkg.get("ecosystem", "")
            for dep in conn.execute("SELECT * FROM repo_packages WHERE lower(name)=lower(?)", (pkg.get("name", ""),)):
                if eco and dep["ecosystem"].lower() != eco.lower().replace("pip", "pypi"):
                    continue
                key = (dep["repo"], dep["name"], dep["version"], dep["lockfile"])
                if key in seen:
                    continue
                hit = in_range(dep["version"], pkg.get("range", ""), dep["ecosystem"])
                if hit is False:
                    continue
                seen.add(key)
                results.append(_result(repos, {
                    "repo": dep["repo"], "match": "advisory-range" if hit else "advisory-range (version unpinned)",
                    "ecosystem": dep["ecosystem"], "package": dep["name"], "version": dep["version"],
                    "fixed": pkg.get("fixed", ""), "lockfile": dep["lockfile"], "line": dep["line"],
                    "vuln_id": adv["ghsa_id"], "vulnerable_range": pkg.get("range", "")}))

    # 3. Infra: KEV vendor/product or NVD CPE products that appear in a repo profile
    products = set()
    kev = conn.execute("SELECT vendor, product, required_action FROM kev WHERE cve_id=?", (vid,)).fetchone()
    if kev:
        products |= {kev["product"].lower(), kev["vendor"].lower()}
    nvd = conn.execute("SELECT cpes FROM cves WHERE cve_id=?", (vid,)).fetchone()
    if nvd:
        for cpe in loads(nvd["cpes"], []):
            parts = cpe.split(":")
            if len(parts) > 4:
                products |= {parts[3].lower(), parts[4].lower()}
    products.discard("")
    for name, info in repos.items():
        comps = components(info["profile"])
        hits = sorted(c for c in comps if any(c == p or re.search(rf"\b{re.escape(c)}\b", p) for p in products))
        if hits and not any(r["repo"] == name for r in results):
            results.append({"repo": name, "match": "infra (product name)", "components": hits,
                            "remediation": (kev["required_action"] if kev else
                                            f"Check whether the deployed {', '.join(hits)} version is affected "
                                            f"by {vid}; patch per vendor advisory.")})
    return {"query": vid, "type": "vuln", "affected": bool(results), "results": results}


def match_package(conn, query: str) -> dict:
    eco, name, version = None, query.strip(), None
    if ":" in name and not name.startswith("@"):
        e, rest = name.split(":", 1)
        if e.lower() in ECOSYSTEM_ALIASES:
            eco, name = ECOSYSTEM_ALIASES[e.lower()], rest
    at = name.rfind("@")
    if at > 0:
        name, version = name[:at], name[at + 1:]
    repos = _repos(conn)
    results = []
    for dep in conn.execute("SELECT * FROM repo_packages WHERE lower(name)=lower(?)", (name,)):
        if eco and dep["ecosystem"] != eco:
            continue
        if version and dep["version"] != version:
            continue
        vulns = conn.execute("SELECT vuln_id, fixed, severity FROM findings WHERE status='open' AND repo=? "
                             "AND package=? AND version=? AND lockfile=?",
                             (dep["repo"], dep["name"], dep["version"], dep["lockfile"])).fetchall()
        fixed = max((v["fixed"] for v in vulns if v["fixed"]), default="",
                    key=lambda x: vkey(x, dep["ecosystem"]))
        results.append(_result(repos, {
            "repo": dep["repo"], "match": "dependency", "ecosystem": dep["ecosystem"], "package": dep["name"],
            "version": dep["version"], "fixed": fixed, "lockfile": dep["lockfile"], "line": dep["line"],
            "open_vulns": [v["vuln_id"] for v in vulns],
            **({} if vulns else {"remediation": "No known open vulnerabilities for this version."})}))
    return {"query": query, "type": "package", "affected": bool(results), "results": results}


def match(conn, query: str) -> dict:
    return match_vuln(conn, query) if is_vuln_id(query) else match_package(conn, query)


def mentioned_packages(conn, text: str) -> list[dict]:
    """Dependencies named in a news item about a package ecosystem (supply-chain style)."""
    if not re.search(r"\b(npm|pypi|package|packages|crate|rubygems|maven|nuget|library|dependency)\b", text, re.I):
        return []
    out, seen = [], set()
    for dep in conn.execute("SELECT DISTINCT repo, ecosystem, name FROM repo_packages"):
        n = dep["name"]
        if len(n) < 4 or (dep["repo"], n) in seen:
            continue
        if re.search(rf"(?<![\w@/.-]){re.escape(n)}(?![\w/-])", text):
            seen.add((dep["repo"], n))
            out.append({"repo": dep["repo"], "ecosystem": dep["ecosystem"], "package": n})
    return out


def mentioned_components(conn, text: str) -> list[dict]:
    out = []
    for name, info in _repos(conn).items():
        hits = sorted(c for c in components(info["profile"]) if len(c) >= 4 and
                      re.search(rf"\b{re.escape(c)}\b", text, re.I))
        if hits:
            out.append({"repo": name, "components": hits})
    return out

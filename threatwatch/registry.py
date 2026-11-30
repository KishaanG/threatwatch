"""Codebase registry: repo profiles (rebuilt when git HEAD changes) and
osv-scanner findings (every run)."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import yaml

from .db import loads, now_iso
from .versions import pick_fixed

log = logging.getLogger("threatwatch.registry")

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
             ".next", ".cache", "target", "vendor", ".tox", ".mypy_cache", ".pytest_cache", "coverage"}
EXT_LANG = {
    ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin",
    ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++",
    ".swift": "Swift", ".sh": "Shell", ".bash": "Shell", ".sql": "SQL", ".vue": "Vue", ".svelte": "Svelte",
    ".html": "HTML", ".css": "CSS", ".scss": "CSS", ".tf": "HCL", ".lua": "Lua", ".dart": "Dart",
}
FRAMEWORKS = {
    "PyPI": {"fastapi": "FastAPI", "django": "Django", "flask": "Flask", "starlette": "Starlette",
             "uvicorn": "Uvicorn", "gunicorn": "Gunicorn", "sqlalchemy": "SQLAlchemy", "celery": "Celery",
             "pydantic": "Pydantic", "aiohttp": "aiohttp", "tornado": "Tornado", "streamlit": "Streamlit"},
    "npm": {"react": "React", "next": "Next.js", "vue": "Vue", "svelte": "Svelte", "@sveltejs/kit": "SvelteKit",
            "express": "Express", "vite": "Vite", "three": "three.js", "@angular/core": "Angular",
            "nuxt": "Nuxt", "fastify": "Fastify", "koa": "Koa", "@nestjs/core": "NestJS", "astro": "Astro"},
    "Go": {"github.com/gin-gonic/gin": "Gin", "github.com/labstack/echo/v4": "Echo"},
    "crates.io": {"actix-web": "Actix", "axum": "Axum", "rocket": "Rocket", "tokio": "Tokio"},
    "RubyGems": {"rails": "Rails", "sinatra": "Sinatra"},
    "Packagist": {"laravel/framework": "Laravel", "symfony/symfony": "Symfony"},
}
INFRA_FILES = {
    "docker-compose": re.compile(r"^(docker-)?compose[\w.-]*\.ya?ml$"),
    "kubernetes": re.compile(r"^(deployment|service|ingress|kustomization)[\w.-]*\.ya?ml$"),
    "helm": re.compile(r"^Chart\.yaml$"),
    "terraform": re.compile(r"\.tf$"),
    "github-actions": None,  # by path
    "fly.io": re.compile(r"^fly\.toml$"),
    "vercel": re.compile(r"^vercel\.json$"),
    "netlify": re.compile(r"^netlify\.toml$"),
    "cloudflare-workers": re.compile(r"^wrangler\.toml$"),
    "procfile": re.compile(r"^Procfile$"),
    "systemd": re.compile(r"\.service$"),
}


# ---------- file walking ----------

def list_files(path: Path) -> list[str]:
    """Repo-relative files. Uses git when available (respects .gitignore)."""
    try:
        res = subprocess.run(["git", "-C", str(path), "ls-files", "-co", "--exclude-standard"],
                             capture_output=True, text=True, timeout=60)
        if res.returncode == 0:
            return [f for f in res.stdout.splitlines()
                    if f and not any(p in SKIP_DIRS for p in Path(f).parts)]
    except (OSError, subprocess.SubprocessError):
        pass
    out = []
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            out.append(os.path.relpath(os.path.join(root, f), path))
    return out


def git_head(path: Path) -> str:
    try:
        res = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=30)
        return res.stdout.strip() if res.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _read(path: Path, limit: int = 2_000_000) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""


# ---------- osv-scanner ----------

def osv_binary() -> str | None:
    return shutil.which("osv-scanner") or (str(Path.home() / ".local/bin/osv-scanner")
                                            if (Path.home() / ".local/bin/osv-scanner").exists() else None)


def run_osv(path: Path) -> dict:
    exe = osv_binary()
    if not exe:
        raise RuntimeError("osv-scanner not found on PATH or in ~/.local/bin")
    res = subprocess.run([exe, "scan", "source", "-r", "--all-packages", "--format", "json", str(path)],
                         capture_output=True, text=True, timeout=900)
    # exit 0 = clean, 1 = vulns found, 128 = no packages found
    if res.returncode == 128:
        return {"results": []}
    if res.returncode not in (0, 1):
        raise RuntimeError(f"osv-scanner exit {res.returncode}: {res.stderr.strip()[-300:]}")
    return json.loads(res.stdout or "{}")


class LineFinder:
    """Locates the line declaring a package inside a lockfile/manifest."""

    def __init__(self):
        self._cache: dict[str, list[str]] = {}

    def lines(self, path: str) -> list[str]:
        if path not in self._cache:
            self._cache[path] = _read(Path(path), 50_000_000).splitlines()
        return self._cache[path]

    def find(self, path: str, name: str, version: str = "") -> int | None:
        lines = self.lines(path)
        base = os.path.basename(path)
        q = re.escape(name)
        if base == "package-lock.json":
            pats = [rf'"node_modules/(?:.*/node_modules/)?{q}"\s*:']
        elif base in ("yarn.lock", "pnpm-lock.yaml"):
            pats = [rf'^"?/?{q}@', rf"^\s+/?{q}@", rf"^\s+'?/?{q}@"]
        elif base.endswith(".txt") or base.endswith(".in"):
            norm = "[-_.]".join(map(re.escape, re.split(r"[-_.]", name)))  # PEP 503 name forms
            pats = [rf"^\s*{norm}\s*(\[|==|>=|<=|~=|!=|<|>|=|$|;|\s)"]
        elif base in ("poetry.lock", "uv.lock", "Cargo.lock", "pdm.lock"):
            pats = [rf'^name\s*=\s*"{q}"']
        elif base == "go.mod" or base == "go.sum":
            pats = [rf"^\s*(require\s+)?{q}\s"]
        else:
            pats = [rf'["\']{q}["\']', rf"\b{q}\b"]
        regs = [re.compile(p, re.I) for p in pats]
        first = None
        for i, line in enumerate(lines, 1):
            if any(r.search(line) for r in regs):
                if not version:
                    return i
                first = first or i
                # prefer the entry whose next few lines carry our version
                window = " ".join(lines[i - 1:i + 4])
                if version in window:
                    return i
        return first


    def scope(self, path: str, line: int | None) -> str:
        """'dev' for development-only dependencies, else ''."""
        base = os.path.basename(path).lower()
        if base == "package-lock.json" and line:
            lines = self.lines(path)
            indent = len(lines[line - 1]) - len(lines[line - 1].lstrip())
            for l in lines[line:line + 60]:
                if l.strip().startswith("}") and len(l) - len(l.lstrip()) <= indent:
                    break
                if re.search(r'"dev(Optional)?"\s*:\s*true', l):
                    return "dev"
            return ""
        if re.search(r"(^|[-_.])(dev|test|tests|lint|docs)([-_.]|$)", base):
            return "dev"
        return ""


def parse_osv(report: dict, finder: LineFinder | None = None):
    """-> (packages, findings) from osv-scanner JSON."""
    finder = finder or LineFinder()
    packages, findings = {}, {}
    for res in report.get("results") or []:
        lockfile = (res.get("source") or {}).get("path", "")
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            name, eco = pkg.get("name", ""), pkg.get("ecosystem", "")
            version = pkg.get("version", "")
            line = finder.find(lockfile, name, version) if lockfile else None
            if not version and line:
                m = re.search(r"(==|>=|~=|<=|@|\^|~)\s*([^\s;,#]+)", finder.lines(lockfile)[line - 1])
                version = (m.group(1) + m.group(2)).lstrip("=@") if m else ""
            scope = finder.scope(lockfile, line) if lockfile else ""
            packages[(eco, name, version, lockfile)] = (line, scope)
            vulns = {v.get("id"): v for v in p.get("vulnerabilities") or []}
            groups = p.get("groups") or [{"ids": [i], "aliases": vulns[i].get("aliases", []), "max_severity": ""}
                                         for i in vulns]
            for g in groups:
                ids = g.get("ids") or []
                if not ids:
                    continue
                # Prefer a GHSA/CVE id as the primary for readability.
                aliases = sorted(set(g.get("aliases") or []) | set(ids))
                primary = next((a for a in aliases if a.startswith("GHSA-")), None) or \
                    next((a for a in aliases if a.startswith("CVE-")), ids[0])
                fixed_versions, summary = [], ""
                for vid in ids:
                    v = vulns.get(vid) or {}
                    summary = summary or v.get("summary", "") or (v.get("details", "") or "")[:200]
                    for aff in v.get("affected") or []:
                        if (aff.get("package") or {}).get("name", name).lower() != name.lower():
                            continue
                        for r in aff.get("ranges") or []:
                            fixed_versions += [e["fixed"] for e in r.get("events") or [] if e.get("fixed")]
                findings[(primary, name, version, lockfile)] = {
                    "vuln_id": primary, "aliases": aliases, "ecosystem": eco, "package": name,
                    "version": version, "fixed": pick_fixed(version, fixed_versions, eco),
                    "lockfile": lockfile, "line": line, "summary": summary[:300],
                    "severity": str(g.get("max_severity") or ""), "scope": scope,
                }
    return packages, list(findings.values())


def store_scan(conn, repo: str, packages: dict, findings: list[dict]) -> list[dict]:
    """Replace the package list, upsert findings and resolve vanished ones.
    Returns findings that are new for this repo."""
    ts = now_iso()
    conn.execute("DELETE FROM repo_packages WHERE repo=?", (repo,))
    conn.executemany("INSERT OR REPLACE INTO repo_packages (repo,ecosystem,name,version,lockfile,line,scope) "
                     "VALUES (?,?,?,?,?,?,?)",
                     [(repo, eco, name, ver, lf, line, scope) for (eco, name, ver, lf), (line, scope)
                      in packages.items()])
    new, seen = [], set()
    for f in findings:
        k = (repo, f["vuln_id"], f["package"], f["version"], f["lockfile"])
        seen.add(k)
        row = conn.execute("SELECT status FROM findings WHERE repo=? AND vuln_id=? AND package=? AND version=? "
                           "AND lockfile=?", k).fetchone()
        if row is None:
            conn.execute("INSERT INTO findings (repo,vuln_id,aliases,ecosystem,package,version,fixed,lockfile,line,"
                         "summary,severity,first_seen,last_seen,status,scope) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?)",
                         (repo, f["vuln_id"], json.dumps(f["aliases"]), f["ecosystem"], f["package"], f["version"],
                          f["fixed"], f["lockfile"], f["line"], f["summary"], f["severity"], ts, ts,
                          f.get("scope", "")))
            new.append({**f, "repo": repo})
        else:
            conn.execute("UPDATE findings SET aliases=?, fixed=?, line=?, summary=?, severity=?, last_seen=?, "
                         "status='open', scope=? WHERE repo=? AND vuln_id=? AND package=? AND version=? AND lockfile=?",
                         (json.dumps(f["aliases"]), f["fixed"], f["line"], f["summary"], f["severity"], ts,
                          f.get("scope", ""), *k))
    for r in conn.execute("SELECT repo,vuln_id,package,version,lockfile FROM findings WHERE repo=? AND status='open'",
                          (repo,)).fetchall():
        if tuple(r) not in seen:
            conn.execute("UPDATE findings SET status='resolved', last_seen=? WHERE repo=? AND vuln_id=? AND "
                         "package=? AND version=? AND lockfile=?", (ts, *tuple(r)))
    return new


# ---------- profile ----------

def _compose_info(text: str) -> dict:
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return {}
    services = {}
    for name, svc in (doc.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        services[name] = {k: svc[k] for k in ("image", "ports", "expose") if k in svc}
        if isinstance(svc.get("build"), (str, dict)):
            services[name]["build"] = svc["build"] if isinstance(svc["build"], str) else svc["build"].get("context", ".")
    return services


def dependency_list(path: Path, packages: dict) -> list[dict]:
    root = str(Path(path).expanduser().resolve())
    return [{"ecosystem": eco, "name": name, "version": ver,
             "lockfile": os.path.relpath(lf, root) if lf.startswith(root) else lf, "line": line,
             **({"scope": scope} if scope else {})}
            for (eco, name, ver, lf), (line, scope) in sorted(packages.items(), key=lambda kv: (kv[0][0], kv[0][1].lower(), kv[0][3]))]


def build_profile(path: Path, packages: dict | None = None) -> dict:
    path = Path(path).expanduser().resolve()
    files = list_files(path)
    langs = Counter(EXT_LANG[Path(f).suffix.lower()] for f in files if Path(f).suffix.lower() in EXT_LANG)
    profile = {"path": str(path), "head": git_head(path), "languages": dict(langs.most_common()),
               "frameworks": [], "dependencies": [], "docker_images": [], "web_servers": [],
               "infra": [], "exposed_ports": [], "manifests": []}
    ports, images, servers, infra = set(), [], [], set()
    for rel in files:
        p = path / rel
        base = p.name
        if base.startswith("Dockerfile") or base.endswith(".Dockerfile") or base == "Containerfile":
            text = _read(p)
            for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", text, re.M | re.I):
                img = m.group(1)
                stages = {x.get("stage") for x in images if x["file"] == rel}
                if img.lower() != "scratch" and img not in stages:
                    images.append({"file": rel, "image": img, "stage": m.group(2) or ""})
            for m in re.finditer(r"^\s*EXPOSE\s+(.+)$", text, re.M | re.I):
                for port in m.group(1).split():
                    ports.add(f"{port} ({rel})")
            infra.add("docker")
        elif base.endswith(".conf") and re.search(r"server\s*\{|location\s+\S+\s*\{|^\s*listen\s",
                                                  text := _read(p), re.M):
            servers.append({"type": "nginx", "file": rel})
            for m in re.finditer(r"^\s*listen\s+([^;]+);", text, re.M):
                ports.add(f"{m.group(1).strip()} ({rel})")
        elif base in ("httpd.conf", "apache2.conf", ".htaccess"):
            servers.append({"type": "apache", "file": rel})
        elif base == "Caddyfile":
            servers.append({"type": "caddy", "file": rel})
        elif base == "traefik.yml" or base == "traefik.toml":
            servers.append({"type": "traefik", "file": rel})
        if rel.startswith(".github/workflows/"):
            infra.add("github-actions")
        for label, rx in INFRA_FILES.items():
            if rx is not None and rx.search(base):
                infra.add(label)
                if label == "docker-compose":
                    svcs = _compose_info(_read(p))
                    for svc, info in svcs.items():
                        if info.get("image"):
                            images.append({"file": rel, "image": str(info["image"]), "stage": f"service:{svc}"})
                        for port in info.get("ports") or []:
                            ports.add(f"{port} ({rel}:{svc})")
                    profile.setdefault("compose", {})[rel] = svcs
        if base in ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "Gemfile",
                    "composer.json", "pom.xml", "build.gradle") or base.endswith(".lock") or base.endswith("-lock.json"):
            profile["manifests"].append(rel)
    deps = dependency_list(path, packages or {})
    fw = {f"{FRAMEWORKS[d['ecosystem']][d['name'].lower()]} {d['version']}".strip() for d in deps
          if d["name"].lower() in FRAMEWORKS.get(d["ecosystem"], {})}
    profile.update(frameworks=sorted(fw), dependencies=deps, docker_images=images, web_servers=servers,
                   infra=sorted(infra), exposed_ports=sorted(ports))
    return profile


def components(profile: dict) -> set[str]:
    """Product names a news item or KEV entry might mention (lowercase)."""
    out = set()
    for img in profile.get("docker_images") or []:
        name = img["image"].split("@")[0].rsplit("/", 1)[-1].split(":")[0].lower()
        if name and not name.startswith("$"):
            out.add(name)
    for s in profile.get("web_servers") or []:
        out.add(s["type"])
    for f in profile.get("frameworks") or []:
        out.add(f.split(" ")[0].lower())
    return out


# ---------- registry sync ----------

def repo_name(path: str) -> str:
    return Path(path).expanduser().resolve().name


def sync_repos(conn, cfg) -> list[dict]:
    out = []
    for r in cfg.get("repos") or []:
        p = str(Path(r["path"]).expanduser().resolve())
        name = r.get("name") or repo_name(p)
        conn.execute("INSERT INTO repos(name,path,note) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET "
                     "path=excluded.path, note=excluded.note", (name, p, r.get("note", "")))
        out.append({"name": name, "path": p, "note": r.get("note", "")})
    return out


def refresh_repo(conn, name: str, path: str, scanner=run_osv, force_profile: bool = False) -> dict:
    """Run osv-scanner (every run), store findings, rebuild profile if HEAD moved."""
    p = Path(path)
    if not p.is_dir():
        raise FileNotFoundError(f"repo path missing: {path}")
    packages, findings = parse_osv(scanner(p))
    if not packages:
        # osv-scanner exits 128 ("No package sources found") when it can't see the manifests,
        # e.g. hidden by a .gitignore. Storing that would mark every open finding resolved.
        had = conn.execute("SELECT COUNT(*) FROM repo_packages WHERE repo=?", (name,)).fetchone()[0]
        if had:
            raise RuntimeError(f"osv-scanner found no packages in {name} (it had {had}); "
                               f"findings left unchanged")
    new = store_scan(conn, name, packages, findings)
    head = git_head(p)
    row = conn.execute("SELECT head, profile FROM repos WHERE name=?", (name,)).fetchone()
    rebuilt = False
    if force_profile or not row or not row["profile"] or row["head"] != head or not head:
        profile = build_profile(p, packages)
        conn.execute("UPDATE repos SET head=?, profile=?, profiled_at=? WHERE name=?",
                     (head, json.dumps(profile), now_iso(), name))
        rebuilt = True
    else:
        # dependency versions may change without a commit (uncommitted lockfile edits)
        profile = loads(row["profile"], {})
        fresh = dependency_list(p, packages)
        if fresh != profile.get("dependencies"):
            profile["dependencies"] = fresh
            conn.execute("UPDATE repos SET profile=? WHERE name=?", (json.dumps(profile), name))
    conn.execute("UPDATE repos SET scanned_at=? WHERE name=?", (now_iso(), name))
    return {"repo": name, "packages": len(packages), "findings": len(findings), "new_findings": new,
            "profile_rebuilt": rebuilt}

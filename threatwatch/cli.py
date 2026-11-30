"""tw: query the threatwatch database.

  tw match <CVE|GHSA|package>   affected repos, lockfile:line, current and fixed version
  tw repo add <path> [--note]   register a repo (written to repos.yaml) and scan it
  tw repo <name>                profile and open findings
  tw repos                      list registered repos
  tw actor <name>               ATT&CK group info, aliases, techniques, software
  tw recent [--days N] [--all]  recent items (high-signal only unless --all)
  tw digest [--dry-run]         daily digest of significant items matching no repo (JSON)
  tw patches                    auto-patch attempts and their PRs
  tw patch plan                 what the auto-patch stage would patch next (changes nothing)
  tw patch retry <id>           let the auto-patch stage try attempt <id> again
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import autopatch
from . import config as C
from .actors import actor_info
from .db import connect, loads
from .matcher import match
from .registry import refresh_repo, repo_name, sync_repos
from .run import evaluate_news, evaluate_vuln, keyword_hits, parse_date, public, run_digest
from .util import setup_logging


def _print(obj, as_json):
    if as_json:
        print(json.dumps(obj, indent=2, ensure_ascii=False))
        return True
    return False


# ---------- match ----------

def cmd_match(conn, args):
    res = match(conn, args.query)
    if _print(res, args.json):
        return 0 if res["results"] else 1
    if not res["results"]:
        print(f"{res['query']}: no registered repo is affected.")
        return 1
    print(f"{res['query']}: {len(res['results'])} match(es)")
    for r in res["results"]:
        if "components" in r:
            print(f"  [{r['repo']}] {r['match']}: {', '.join(r['components'])}")
        elif "files" in r:
            print(f"  [{r['repo']}] {r['match']}: {', '.join(r['files'])}")
        else:
            loc = f"{r['lockfile']}:{r['line']}" if r.get("line") else r.get("lockfile", "")
            vid = f" {r['vuln_id']}" if r.get("vuln_id") else ""
            ov = f" open: {', '.join(r['open_vulns'])}" if r.get("open_vulns") else ""
            print(f"  [{r['repo']}] {r.get('ecosystem')}/{r['package']} {r.get('version') or '?'} "
                  f"-> fixed {r.get('fixed') or 'n/a'}  ({loc}){vid}  [{r['match']}]{ov}")
        print(f"      fix: {r['remediation']}")
    return 0


# ---------- repo ----------

def add_repo_to_config(path: str, note: str, config_path: Path = None) -> bool:
    """Append a repo entry to repos.yaml (gitignored), preserving comments. False if
    already present."""
    config_path = Path(config_path or C.REPOS_PATH)
    text = config_path.read_text() if config_path.exists() else (
        "# Registered codebases (gitignored). Format: see repos.example.yaml.\n")
    cfg = yaml.safe_load(text) or {}
    want = str(Path(path).expanduser().resolve())
    for r in cfg.get("repos") or []:
        if str(Path(r["path"]).expanduser().resolve()) == want:
            return False
    home = str(Path.home())
    shown = "~" + want[len(home):] if want.startswith(home + "/") else want
    entry = f"  - path: {json.dumps(shown)}\n    note: {json.dumps(note or '')}\n"
    lines = text.splitlines(keepends=True)
    idx = next((i for i, l in enumerate(lines) if re.match(r"^repos:\s*(\[\s*\])?\s*(#.*)?$", l)), None)
    if idx is None:
        new = text + ("" if text.endswith("\n") or not text else "\n") + "repos:\n" + entry
    else:
        lines[idx] = "repos:\n"
        end = idx + 1
        while end < len(lines) and (lines[end].startswith((" ", "\t")) or not lines[end].strip()):
            end += 1
        while end > idx + 1 and not lines[end - 1].strip():  # keep trailing blank lines after the block
            end -= 1
        lines.insert(end, entry)
        new = "".join(lines)
    parsed = yaml.safe_load(new)
    assert any(str(Path(r["path"]).expanduser().resolve()) == want for r in parsed["repos"])
    config_path.write_text(new)
    return True


def cmd_repo(conn, args):
    if args.name == "add":
        if not args.path:
            print("usage: tw repo add <path> [--note '...']", file=sys.stderr)
            return 2
        p = Path(args.path).expanduser().resolve()
        if not p.is_dir():
            print(f"not a directory: {p}", file=sys.stderr)
            return 2
        added = add_repo_to_config(str(p), args.note or "")
        print(f"{'registered' if added else 'already registered'}: {p}")
        sync_repos(conn, C.load_config())
        res = refresh_repo(conn, repo_name(str(p)), str(p), force_profile=True)
        conn.commit()
        print(f"scanned: {res['packages']} packages, {res['findings']} open findings")
        return 0
    row = conn.execute("SELECT * FROM repos WHERE name=? OR path=?",
                       (args.name, str(Path(args.name).expanduser().resolve()))).fetchone()
    if not row:
        print(f"unknown repo {args.name!r}. Registered: "
              f"{', '.join(r[0] for r in conn.execute('SELECT name FROM repos')) or 'none'}", file=sys.stderr)
        return 1
    profile = loads(row["profile"], {})
    findings = [dict(f) for f in conn.execute(
        "SELECT vuln_id, aliases, ecosystem, package, version, fixed, lockfile, line, severity, summary, first_seen, scope "
        "FROM findings WHERE repo=? AND status='open' ORDER BY CAST(severity AS REAL) DESC, package", (row["name"],))]
    for f in findings:
        f["aliases"] = loads(f["aliases"], [])
        if f["lockfile"].startswith(row["path"] + "/"):
            f["lockfile"] = f["lockfile"][len(row["path"]) + 1:]
    if args.json:
        return 0 if _print({"name": row["name"], "path": row["path"], "note": row["note"], "head": row["head"],
                            "profiled_at": row["profiled_at"], "scanned_at": row["scanned_at"],
                            "profile": profile, "open_findings": findings}, True) else 0
    print(f"{row['name']}  ({row['path']})")
    print(f"  deploy: {row['note']}")
    print(f"  HEAD {str(row['head'])[:12]}  profiled {row['profiled_at']}  scanned {row['scanned_at']}")
    langs = profile.get("languages", {})
    print(f"  languages: {', '.join(f'{k} ({v})' for k, v in list(langs.items())[:8])}")
    print(f"  frameworks: {', '.join(profile.get('frameworks', [])) or '-'}")
    print(f"  docker images: {', '.join(sorted({i['image'] for i in profile.get('docker_images', [])})) or '-'}")
    print(f"  web servers: {', '.join(sorted({s['type'] + ' (' + s['file'] + ')' for s in profile.get('web_servers', [])})) or '-'}")
    print(f"  infra: {', '.join(profile.get('infra', [])) or '-'}")
    print(f"  exposed ports: {', '.join(profile.get('exposed_ports', [])) or '-'}")
    deps = profile.get("dependencies", [])
    by_eco = {}
    for d in deps:
        by_eco[d["ecosystem"]] = by_eco.get(d["ecosystem"], 0) + 1
    print(f"  dependencies: {len(deps)} ({', '.join(f'{k}: {v}' for k, v in by_eco.items())}); "
          f"`tw repo {row['name']} --json` for the full list")
    print(f"  open findings: {len(findings)}")
    for f in findings:
        print(f"    {f['severity'] or '?':>4}  {f['vuln_id']:<22} {f['ecosystem']}/{f['package']} {f['version']} "
              f"-> {f['fixed'] or 'no fix'}  ({f['lockfile']}{':' + str(f['line']) if f['line'] else ', transitive'})"
              f"{'  [dev]' if f.get('scope') == 'dev' else ''}")
    return 0


def cmd_repos(conn, args):
    rows = [dict(r) for r in conn.execute(
        "SELECT r.name, r.path, r.note, r.scanned_at, (SELECT COUNT(*) FROM findings f WHERE f.repo=r.name "
        "AND f.status='open') AS open_findings FROM repos r ORDER BY r.name")]
    if _print(rows, args.json):
        return 0
    for r in rows:
        print(f"{r['name']:<24} {r['open_findings']:>3} open  {r['path']}  -- {r['note']}")
    return 0


# ---------- actor ----------

def cmd_actor(conn, args):
    info = actor_info(conn, " ".join(args.name))
    if _print(info, args.json):
        return 0 if "error" not in info else 1
    if "error" in info:
        print(info["error"], file=sys.stderr)
        for c in info.get("candidates", []):
            print(f"  {c}", file=sys.stderr)
        return 1
    print(f"{info['name']} ({info['attack_id']})  {info['url']}")
    print(f"  aliases: {', '.join(info['aliases'])}")
    print(f"  updated: {info['modified'][:10]}")
    desc = re.sub(r"\(Citation:[^)]*\)", "", info["description"])
    desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)
    print(f"  {desc[:700]}")
    print(f"  techniques ({len(info['techniques'])}):")
    for t in info["techniques"]:
        print(f"    {t['id']:<10} {t['name']}  [{', '.join(t['tactics'])}]")
    print(f"  software ({len(info['software'])}): " + ", ".join(f"{s['name']} ({s['id']})" for s in info["software"]))
    return 0


# ---------- recent ----------

def cmd_recent(conn, args):
    cfg = C.load_config()
    th, kws = cfg["thresholds"], cfg.get("keywords") or []
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
    # Each item's own date (KEV dateAdded, NVD/GHSA publish date); first_seen only as fallback.
    vids = {}
    for r in conn.execute("SELECT cve_id, date_added, first_seen FROM kev"):
        vids[r[0]] = r[1] or r[2]
    for r in conn.execute("SELECT cve_id, published, first_seen FROM cves"):
        vids.setdefault(r[0], r[1] or r[2])
    for r in conn.execute("SELECT ghsa_id, cve_id, published, first_seen FROM advisories"):
        vids.setdefault(r[1] or r[0], r[2] or r[3])
    items = []
    for vid, when in vids.items():
        dt = parse_date(when)
        if dt and dt >= cutoff:
            items.append(evaluate_vuln(conn, {"id": vid, "sources": set(), "aliases": set(), "findings": []}, th))
    for r in conn.execute("SELECT * FROM news"):
        dt = parse_date(r["published"]) or parse_date(r["first_seen"])
        if dt and dt >= cutoff and (args.all or keyword_hits(f"{r['title']} {r['summary']}", kws)):
            items.append(evaluate_news(conn, r, th, kws))
    if not args.all:
        items = [i for i in items if i["reasons"]]
    items.sort(key=lambda i: (i["_score"], str(i.get("published") or "")), reverse=True)
    items = items[: args.limit]
    if _print([public(i) for i in items], args.json):
        return 0
    if not items:
        print(f"nothing in the last {args.days} day(s)")
    for i in items:
        flag = "*" if i["reasons"] else " "
        aff = " AFFECTS: " + ",".join(sorted({r["repo"] for r in i["match"]["results"]})) if i["match"]["results"] else ""
        score = (f"cvss {i.get('cvss')}" if i.get("cvss") else "") + (f" epss {i.get('epss')}" if i.get("epss") else "")
        print(f"{flag} {str(i.get('published') or '')[:10]:<10} {i['id'] if i['kind'] == 'vuln' else i['feed']:<26} "
              f"{i['title'][:90]}  {score.strip()}  [{', '.join(i['reasons'])}]{aff}")
    return 0


# ---------- digest ----------

def cmd_digest(conn, args):
    cfg = C.load_config()
    if args.hours:
        cfg["digest_hours"] = args.hours
    out = run_digest(conn, cfg, dry_run=args.dry_run)
    print(json.dumps(out, separators=(",", ":"), ensure_ascii=False))
    return 0


# ---------- auto-patch ----------

def cmd_patches(conn, args):
    rows = [dict(r) for r in conn.execute(
        "SELECT id, repo, ecosystem, package, version, target, lockfile, status, detail, pr_url, created_at, "
        "updated_at FROM patches ORDER BY id DESC")]
    if _print(rows, args.json):
        return 0
    if not rows:
        print("no auto-patch attempts yet (tw patch plan shows what is next)")
    for r in rows:
        extra = r["pr_url"] or r["detail"] or ""
        print(f"#{r['id']:<4} {r['status']:<13} {r['ecosystem']}/{r['package']} {r['version']} -> {r['target']}  "
              f"({r['repo']}, {r['lockfile']})  {str(r['updated_at'])[:16]}  {extra}")
    return 0


def cmd_patch(conn, args):
    if args.action == "plan":
        out = autopatch.plan(conn, C.load_config())
        if _print(out, args.json):
            return 0
        print(f"auto-patch {'enabled' if out['enabled'] else 'DISABLED'}; "
              f"{out['open_prs']} open automatic PR(s), max {out['max_open_prs']}")
        for c in out["candidates"]:
            state = "attempted" if c["already_attempted"] else ("cannot patch: " + c["problem"]) \
                if c.get("problem") else "next"
            print(f"  {c['ecosystem']}/{c['package']} {c['version']} -> {c['target']}  ({c['repo']}, "
                  f"{c['manifest']})  {', '.join(c['advisories'])}  [{state}]")
        if not out["candidates"]:
            print("  nothing to patch")
        for reason, n in sorted(out["skipped"].items()):
            print(f"  skipped: {n} finding(s), {reason}")
        return 0
    if args.action == "retry":
        if not args.id or not args.id.isdigit():
            print("usage: tw patch retry <id>", file=sys.stderr)
            return 2
        row = conn.execute("SELECT status, pr_url FROM patches WHERE id=?", (int(args.id),)).fetchone()
        if not row:
            print(f"no auto-patch attempt #{args.id}", file=sys.stderr)
            return 1
        if row["status"] in ("pr_open", "running"):
            print(f"#{args.id} is {row['status']}{' (' + row['pr_url'] + ')' if row['pr_url'] else ''}; "
                  f"nothing to retry", file=sys.stderr)
            return 1
        conn.execute("DELETE FROM patches WHERE id=?", (int(args.id),))
        conn.commit()
        print(f"#{args.id} cleared; the next auto-patch run will try it again")
        return 0
    print("usage: tw patch plan | tw patch retry <id>", file=sys.stderr)
    return 2


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tw", description="Query threatwatch intel.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--json", action="store_true", help="JSON output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("match", help="match a CVE/GHSA id or package against registered repos")
    p.add_argument("query")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("repo", help="tw repo add <path> | tw repo <name>")
    p.add_argument("name")
    p.add_argument("path", nargs="?")
    p.add_argument("--note", default="")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("repos", help="list registered repos")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("actor", help="ATT&CK group lookup by name, alias or G-id")
    p.add_argument("name", nargs="+")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("recent", help="recent items")
    p.add_argument("--days", type=float, default=1)
    p.add_argument("--all", action="store_true", help="include items that are not high signal")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("digest", help="daily digest of significant items that match no repo (compact JSON)")
    p.add_argument("--dry-run", action="store_true", help="do not mark items as digested")
    p.add_argument("--hours", type=float, help="override digest_hours")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("patches", help="auto-patch attempts and their PRs")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    p = sub.add_parser("patch", help="tw patch plan | tw patch retry <id>")
    p.add_argument("action", choices=["plan", "retry"])
    p.add_argument("id", nargs="?")
    p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    setup_logging(C.LOG_PATH)
    conn = connect(C.DB_PATH)
    return {"match": cmd_match, "repo": cmd_repo, "repos": cmd_repos, "actor": cmd_actor,
            "recent": cmd_recent, "digest": cmd_digest, "patches": cmd_patches,
            "patch": cmd_patch}[args.cmd](conn, args)


if __name__ == "__main__":
    sys.exit(main())

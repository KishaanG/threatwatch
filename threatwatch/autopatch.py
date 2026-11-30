"""Auto-patch stage: one pull request per vulnerable non-dev dependency.

Deterministic code around a single scoped Claude Code edit:

1. ``candidates`` reads open osv-scanner findings for repos that have an ``autopatch``
   block in config.yaml. It skips dev-only dependencies, findings with no fixed version and
   manifests other than npm ``package-lock.json`` / PyPI ``requirements*.txt``. Findings for
   the same package version are grouped and the target is the highest fixed version, so one
   PR clears all of them.
2. Every field that reaches a prompt, command line, branch name or PR body is checked
   against a strict pattern. Advisory text (summaries, descriptions, feed content) never
   leaves the database.
3. The patch is made in a fresh git worktree branched from ``origin/<base>`` (not from the
   local checkout), and osv-scanner must still report the vulnerability there first.
4. Claude Code (print mode) gets only the validated fields and a tool allowlist: read and
   edit files, and for npm regenerate the lockfile with install scripts disabled. No web, no
   git commit or push, no ``.env``; user-level Claude settings are not loaded.
5. The stage then checks the result itself: only the manifest/lockfile changed, osv-scanner
   no longer reports the advisories, and the area's checks pass inside a throwaway Docker
   container with no credentials mounted.
6. Only then does it commit on ``threatwatch/<ecosystem>-<package>-<version>``, push that one
   branch and open a PR with ``gh pr create``. It never merges or deploys.

One candidate per run, at most ``autopatch.max_open_prs`` automatic PRs open at once, and a
candidate is not retried automatically after a failure (``tw patch retry <id>``).
stdout is a plain-text message for the Threat Watch room, or ``{"wakeAgent":false}`` when
there is nothing to say.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import posixpath
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import config as C
from .db import connect, now_iso
from .matcher import VULN_ID_RE
from .registry import parse_osv, repo_name, run_osv
from .util import clean_text, redact, register_secret, setup_logging
from .versions import compare, is_concrete, key as vkey

log = logging.getLogger("threatwatch.autopatch")

SILENT = '{"wakeAgent":false}'
HERMES_ENV = Path.home() / ".hermes" / ".env"
# Outside any git checkout: osv-scanner honours .gitignore files above the scanned path, and
# ThreatWatch's own .gitignore excludes data/, so a worktree under data/ would scan as empty.
WORKTREES = Path.home() / ".cache" / "threatwatch" / "worktrees"

MANIFESTS = {"npm": re.compile(r"^package-lock\.json$"), "PyPI": re.compile(r"^requirements[\w.-]*\.txt$")}
NAME_RE = {
    "npm": re.compile(r"^(?:@[a-z0-9][a-z0-9._-]{0,100}/)?[a-z0-9][a-z0-9._-]{0,213}$"),
    "PyPI": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$"),
}
VERSION_RE = re.compile(r"^\d[0-9A-Za-z.+-]{0,63}$")
PATH_PART_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,100}$")
ID_RE = re.compile(r"^[A-Za-z0-9-]{3,64}$")
BASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
BRANCH_RE = re.compile(r"^threatwatch/[a-z0-9][a-z0-9.-]{0,120}$")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}(?::[A-Za-z0-9._-]{1,128})?(?:@sha256:[a-f0-9]{64})?$")
PR_URL_RE = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+/pull/\d+$")

# Claude Code tool rules. Deny wins over allow, so the deny list also holds if a project
# settings file ever allows more.
ALLOWED_TOOLS = ["Read", "Edit", "Glob", "Grep"]
NPM_TOOLS = ["Bash(npm install --package-lock-only --ignore-scripts:*)", "Bash(npm ls:*)"]
DENIED_TOOLS = [
    "WebFetch", "WebSearch", "Bash(curl:*)", "Bash(wget:*)", "Bash(ssh:*)", "Bash(scp:*)", "Bash(rsync:*)",
    "Bash(git push:*)", "Bash(git commit:*)", "Bash(git remote:*)", "Bash(gh:*)", "Bash(docker:*)",
    "Bash(npm run:*)", "Bash(npm test:*)", "Bash(npm ci:*)", "Bash(npm exec:*)", "Bash(npm publish:*)",
    "Bash(npx:*)", "Bash(node:*)", "Bash(pip:*)", "Bash(pip3:*)", "Bash(python:*)", "Bash(python3:*)",
    "Bash(sudo:*)", "Read(.env)", "Read(**/.env)", "Read(~/.hermes/**)", "Read(~/.config/gh/**)",
    "Read(~/.ssh/**)", "Read(~/threatwatch/**)",
]


# ---------- running commands ----------

@dataclass
class Proc:
    returncode: int
    stdout: str = ""
    stderr: str = ""


def _text(value) -> str:
    if value is None:
        return ""
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value)


def run_cmd(argv: list[str], cwd: str | None = None, timeout: float | None = None,
            env: dict | None = None) -> Proc:
    """Argument list, never a shell."""
    try:
        r = subprocess.run(argv, cwd=cwd, timeout=timeout, env=env, capture_output=True, text=True)
        return Proc(r.returncode, r.stdout or "", r.stderr or "")
    except subprocess.TimeoutExpired as exc:
        return Proc(124, _text(exc.stdout), f"timed out after {int(timeout or 0)}s")
    except OSError as exc:
        return Proc(127, "", f"{type(exc).__name__}: {exc}")


def tail(text: str, n: int = 12) -> str:
    lines = [l for l in redact(text or "").splitlines() if l.strip()]
    return "\n".join(l[:300] for l in lines[-n:])


# ---------- candidates ----------

class Rejected(Exception):
    """A candidate whose fields fail validation or whose repo lacks a check."""


@dataclass
class Candidate:
    repo: str
    repo_path: str
    ecosystem: str
    package: str
    version: str
    lockfile: str  # repo-relative, POSIX
    target: str
    vulns: list[dict]
    base: str = "main"
    check_key: str = ""
    check: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple:
        return (self.repo, self.ecosystem, self.package, self.version, self.lockfile, self.target)

    @property
    def ids(self) -> list[str]:
        return [v["id"] for v in self.vulns]

    @property
    def severity(self) -> float:
        return max((_sev(v.get("severity")) for v in self.vulns), default=0.0)

    @property
    def manifest_dir(self) -> str:
        return posixpath.dirname(self.lockfile) or "."

    @property
    def allowed_files(self) -> list[str]:
        d = posixpath.dirname(self.lockfile)
        if self.ecosystem == "npm":
            return sorted({posixpath.join(d, "package.json"), posixpath.join(d, "package-lock.json")})
        return [self.lockfile]

    @property
    def branch(self) -> str:
        slug = re.sub(r"[^a-z0-9.]+", "-", f"{self.ecosystem}-{self.package}-{self.target}".lower()).strip("-.")
        return f"threatwatch/{slug[:118]}"

    def describe(self) -> str:
        return f"{self.package} {self.version} → {self.target} ({self.repo}, {self.lockfile})"


def _sev(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def skip_reason(ecosystem, scope, fixed, lockfile) -> str | None:
    """Why a finding is not auto-patched, or None if it is eligible."""
    if scope == "dev":
        return "dev-only"
    if not fixed:
        return "no fixed version"
    if ecosystem not in MANIFESTS:
        return f"unsupported ecosystem ({ecosystem})"
    if not MANIFESTS[ecosystem].match(posixpath.basename(str(lockfile or "").replace(os.sep, "/"))):
        return "unsupported manifest"
    return None


def repo_settings(cfg) -> dict[str, dict]:
    """Repo name -> {path, base, checks} for repos that have an `autopatch` block."""
    out = {}
    for r in cfg.get("repos") or []:
        ap = r.get("autopatch")
        if not isinstance(ap, dict) or not r.get("path"):
            continue
        p = str(Path(r["path"]).expanduser().resolve())
        out[r.get("name") or repo_name(p)] = {"path": p, "base": str(ap.get("base") or "main"),
                                               "checks": ap.get("checks") or {}}
    return out


def find_check(checks: dict, manifest_dir: str) -> tuple[str, dict]:
    """The check whose key is the longest directory prefix of the manifest's directory."""
    best = ("", {})
    for k, v in (checks or {}).items():
        k = str(k).strip("/") or "."
        if not isinstance(v, dict):
            continue
        if k == "." or manifest_dir == k or manifest_dir.startswith(k + "/"):
            if best[0] == "" or len(k) > len(best[0]) or best[0] == ".":
                best = (k, v)
    return best


def _relative(lockfile: str, root: str) -> str | None:
    lf = str(lockfile or "")
    if lf.startswith(root + "/"):
        return lf[len(root) + 1:]
    return None if os.path.isabs(lf) else lf


def candidates(conn, cfg) -> tuple[list[Candidate], list[dict]]:
    """Eligible candidates (highest severity first) and the findings that were skipped."""
    repos = repo_settings(cfg)
    groups: dict[tuple, dict] = {}
    skipped: list[dict] = []
    for f in conn.execute("SELECT * FROM findings WHERE status='open' ORDER BY repo, package, vuln_id"):
        rs = repos.get(f["repo"])
        if not rs:
            continue
        why = skip_reason(f["ecosystem"], f["scope"], f["fixed"], f["lockfile"])
        rel = _relative(f["lockfile"], rs["path"])
        if not why and rel is None:
            why = "manifest outside the repo"
        if why:
            skipped.append({"repo": f["repo"], "package": f["package"], "version": f["version"],
                            "vuln_id": f["vuln_id"], "reason": why})
            continue
        k = (f["repo"], f["ecosystem"], f["package"], f["version"], rel)
        g = groups.setdefault(k, {"fixed": [], "vulns": []})
        g["fixed"].append(f["fixed"])
        g["vulns"].append({"id": f["vuln_id"], "severity": f["severity"]})
    out = []
    for (repo, eco, pkg, ver, rel), g in groups.items():
        rs = repos[repo]
        fixed = [x for x in g["fixed"] if is_concrete(x)] or g["fixed"]
        target = max(fixed, key=lambda x: vkey(x, eco))
        ck, check = find_check(rs["checks"], posixpath.dirname(rel) or ".")
        vulns = sorted(g["vulns"], key=lambda v: (-_sev(v["severity"]), v["id"]))
        out.append(Candidate(repo, rs["path"], eco, pkg, ver, rel, target, vulns, rs["base"], ck, check))
    out.sort(key=lambda c: (-c.severity, c.package.lower(), c.lockfile))
    return out, skipped


def validate(c: Candidate) -> None:
    if c.ecosystem not in NAME_RE:
        raise Rejected(f"unsupported ecosystem {c.ecosystem!r}")
    if not NAME_RE[c.ecosystem].match(c.package):
        raise Rejected("package name failed validation")
    for v in (c.version, c.target):
        if not (VERSION_RE.match(v) and is_concrete(v)):
            raise Rejected("version failed validation")
    if compare(c.target, c.version, c.ecosystem) <= 0:
        raise Rejected("fixed version is not above the current version")
    parts = c.lockfile.split("/")
    if not all(PATH_PART_RE.match(p) for p in parts) or not MANIFESTS[c.ecosystem].match(parts[-1]):
        raise Rejected("manifest path failed validation")
    if not c.ids or not all(ID_RE.match(i) and VULN_ID_RE.match(i) for i in c.ids):
        raise Rejected("advisory id failed validation")
    if not BASE_RE.match(c.base) or ".." in c.base:
        raise Rejected("base branch failed validation")
    if not BRANCH_RE.match(c.branch):
        raise Rejected("branch name failed validation")
    if not c.check:
        raise Rejected(f"no checks configured for {c.manifest_dir} (add one under autopatch.checks)")
    if not IMAGE_RE.match(str(c.check.get("image", ""))):
        raise Rejected("check image failed validation")
    wd = str(c.check.get("workdir", ".")).strip("/") or "."
    if wd != "." and not all(PATH_PART_RE.match(p) for p in wd.split("/")):
        raise Rejected("check workdir failed validation")
    if not str(c.check.get("run", "")).strip():
        raise Rejected("check has no run command")


def eligibility(cfg, result: dict) -> str | None:
    """`autopatch` annotation for a tw match result in the alert output."""
    if not (cfg.get("autopatch") or {}).get("enabled") or result.get("repo") not in repo_settings(cfg):
        return None
    if result.get("match") not in ("osv-scanner", "dependency"):
        return None
    why = skip_reason(result.get("ecosystem"), result.get("scope", ""), result.get("fixed"), result.get("lockfile"))
    return f"skipped ({why})" if why else "eligible"


def annotate(items: list[dict], cfg) -> None:
    for item in items:
        for r in (item.get("match") or {}).get("results") or []:
            e = eligibility(cfg, r)
            if e:
                r["autopatch"] = e


# ---------- the edit ----------

def build_prompt(c: Candidate) -> str:
    """Only validated fields go in: no advisory or feed text."""
    ids = ", ".join(c.ids)
    if c.ecosystem == "npm":
        d = posixpath.dirname(c.lockfile)
        pj = posixpath.join(d, "package.json")
        where = d or "."
        how = (f"- If \"{c.package}\" is a direct dependency in {pj}, raise its range so it resolves to "
               f"{c.target} or later.\n"
               f"- Otherwise it is a transitive dependency: add an \"overrides\" entry for \"{c.package}\" in "
               f"{pj} that excludes every version below {c.target} (for example \"^{c.target}\").\n"
               f"- Then, from {where}/, regenerate the lockfile with exactly this command: "
               f"npm install --package-lock-only --ignore-scripts --no-audit --no-fund\n"
               f"- Confirm with: npm ls --package-lock-only {c.package}")
    else:
        how = (f"- If \"{c.package}\" is listed in {c.lockfile}, change its specifier so only {c.target} or later "
               f"is allowed, keeping the file's existing pinning style.\n"
               f"- Otherwise it is a transitive dependency: add the line `{c.package}>={c.target}  # {ids}`.")
    return (
        f"You are making one dependency security fix in this repository, a git worktree on branch {c.branch}.\n\n"
        f"Task: make the {c.ecosystem} package \"{c.package}\" resolve to version {c.target} or later for "
        f"{c.lockfile}. It is {c.version} now. This fixes {ids}.\n\n"
        f"How:\n{how}\n\n"
        f"Rules:\n"
        f"- Change only these files: {', '.join(c.allowed_files)}. Nothing else.\n"
        f"- Keep the change minimal. Do not upgrade other packages unless {c.target} requires it.\n"
        f"- Do not run tests, git commit, git push, docker or any network tool. ThreatWatch checks, commits "
        f"and opens the pull request after you finish.\n"
        f"- Do not read .env files.\n\n"
        f"End your reply with one line: RESULT: <one sentence describing the change>")


def claude_argv(c: Candidate, ap: dict) -> list[str]:
    allowed = ALLOWED_TOOLS + (NPM_TOOLS if c.ecosystem == "npm" else [])
    # The prompt goes before the variadic tool flags, which would otherwise swallow it.
    return ["claude", "-p", build_prompt(c), "--model", str(ap.get("model") or "opus"),
            "--permission-mode", "acceptEdits", "--output-format", "json",
            "--max-turns", str(int(ap.get("claude_max_turns") or 30)),
            "--setting-sources", "project", "--strict-mcp-config",
            "--allowedTools", *allowed, "--disallowedTools", *DENIED_TOOLS]


def claude_env(base: dict | None = None, hermes_env: Path | None = None) -> dict:
    """Environment for Claude Code: ThreatWatch keys removed; the Claude Code sign-in token
    comes from the environment or, for scheduled runs that never read ~/.bashrc, from the
    ANTHROPIC_TOKEN line of Hermes's .env (the same source the Pole Lab inbox runner uses)."""
    env = dict(os.environ if base is None else base)
    for k in ("ABUSECH_KEY", "NVD_API_KEY"):
        env.pop(k, None)
    if not env.get("CLAUDE_CODE_OAUTH_TOKEN"):
        try:
            for line in Path(hermes_env or HERMES_ENV).read_text().splitlines():
                if line.startswith("ANTHROPIC_TOKEN="):
                    env["CLAUDE_CODE_OAUTH_TOKEN"] = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
        except OSError:
            pass
    register_secret(env.get("CLAUDE_CODE_OAUTH_TOKEN"))
    return env


def docker_argv(c: Candidate, wt: str, ap: dict, uid: int | None = None, gid: int | None = None) -> list[str]:
    """The worktree is the only mount: no home directory, git config, gh token or Claude login."""
    uid = os.getuid() if uid is None else uid
    gid = os.getgid() if gid is None else gid
    wd = str(c.check.get("workdir", ".")).strip("/") or "."
    return ["docker", "run", "--rm", "--user", f"{uid}:{gid}", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", str(ap.get("docker_memory") or "3g"),
            "--cpus", str(ap.get("docker_cpus") or "2"),
            "-e", "HOME=/tmp", "-e", "CI=1", "-e", "npm_config_cache=/tmp/.npm", "-e", "PIP_CACHE_DIR=/tmp/.pip",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{wt}:/src",
            "-w", posixpath.normpath(posixpath.join("/src", wd)),
            str(c.check["image"]), "sh", "-c", str(c.check["run"])]


class ScanError(Exception):
    """osv-scanner did not scan the manifest, so its silence proves nothing."""


def vulnerable_ids(scanner, wt: str, c: Candidate) -> list[str]:
    """Which of the candidate's advisories osv-scanner reports for this package and manifest.
    Fails closed: if the manifest is not among the scanned sources, raise instead of
    reporting it clean."""
    report = scanner(Path(wt))
    sources = set()
    for res in report.get("results") or []:
        p = str((res.get("source") or {}).get("path") or "")
        sources.add(os.path.relpath(p, wt).replace(os.sep, "/") if os.path.isabs(p) else p)
    if c.lockfile not in sources:
        raise ScanError(f"osv-scanner did not scan {c.lockfile} in the worktree")
    _, findings = parse_osv(report)
    want = set(c.ids)
    hits: set[str] = set()
    for f in findings:
        if f["ecosystem"] != c.ecosystem or f["package"].lower() != c.package.lower():
            continue
        lf = str(f.get("lockfile") or "")
        rel = os.path.relpath(lf, wt).replace(os.sep, "/") if os.path.isabs(lf) else lf
        if rel != c.lockfile:
            continue
        hits |= (set(f["aliases"]) | {f["vuln_id"]}) & want
    return sorted(hits)


def changed_files(runner, wt: str) -> list[str]:
    tracked = runner(["git", "-C", wt, "diff", "--name-only", "HEAD", "--"], timeout=60)
    untracked = runner(["git", "-C", wt, "ls-files", "--others", "--exclude-standard"], timeout=60)
    return sorted({l.strip() for l in (tracked.stdout + "\n" + untracked.stdout).splitlines() if l.strip()})


def commit_message(c: Candidate, checks: list[str]) -> str:
    return (f"fix(deps): bump {c.package} {c.version} -> {c.target} in {c.lockfile}\n\n"
            f"Fixes {', '.join(c.ids)}. Opened by the ThreatWatch auto-patch stage.\n"
            + "".join(f"- {x}\n" for x in checks)
            + "\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\n")


def pr_title(c: Candidate) -> str:
    more = f" +{len(c.ids) - 1}" if len(c.ids) > 1 else ""
    return f"fix(deps): {c.package} {c.version} -> {c.target} ({c.ids[0]}{more})"


def pr_body(c: Candidate, checks: list[str], change: str) -> str:
    adv = ", ".join(f"[{i}](https://osv.dev/vulnerability/{i})"
                    + (f" ({v['severity']})" if _sev(v.get("severity")) else "") for v, i in zip(c.vulns, c.ids))
    lines = [
        "Automatic dependency patch opened by ThreatWatch.", "",
        "| | |", "|---|---|",
        f"| Package | `{c.package}` ({c.ecosystem}) |",
        f"| From → to | {c.version} → {c.target} |",
        f"| Manifest | `{c.lockfile}` |",
        f"| Advisories | {adv} |", "",
        "**Checked before this PR was opened**",
        *[f"- {x}" for x in checks], "",
    ]
    if change:
        lines += [f"**Change (Claude Code):** {change}", ""]
    lines += ["Claude Code made the edit from the fields above only; advisory text was not passed to it.",
              "Review before merging. Merging and deploying stay manual."]
    return "\n".join(lines)


# ---------- one patch ----------

@dataclass
class Outcome:
    status: str  # pr_open | failed | rejected | already_fixed
    reason: str = ""
    pr_url: str = ""
    checks: list[str] = field(default_factory=list)
    change: str = ""
    output: str = ""


def _claude_result(p: Proc) -> tuple[bool, str]:
    try:
        out = json.loads(p.stdout)
    except (json.JSONDecodeError, TypeError):
        out = None
    if p.returncode or not isinstance(out, dict) or out.get("is_error"):
        reason = (out or {}).get("result") if isinstance(out, dict) else ""
        return False, str(reason or tail(p.stderr, 5) or f"exit code {p.returncode}")[:400]
    text = str(out.get("result") or "")
    m = re.search(r"RESULT:\s*(.+)", text)
    return True, clean_text(m.group(1) if m else "", 240)


def patch(c: Candidate, pid: int, ap: dict, runner, scanner, env, deadline: float, worktrees: Path) -> Outcome:
    try:
        validate(c)
    except Rejected as exc:
        return Outcome("rejected", str(exc))

    def left(cap: float) -> float:
        return max(30.0, min(float(cap), deadline - time.monotonic()))

    repo = c.repo_path
    wt = str((Path(worktrees) / f"patch-{pid}").resolve())
    try:
        if Path(wt).exists():
            runner(["git", "-C", repo, "worktree", "remove", "--force", wt], timeout=120)
            shutil.rmtree(wt, ignore_errors=True)
        Path(wt).parent.mkdir(parents=True, exist_ok=True)
        r = runner(["git", "-C", repo, "fetch", "-q", "origin", c.base], timeout=left(300))
        if r.returncode:
            return Outcome("failed", "git fetch failed", output=tail(r.stderr, 5))
        runner(["git", "-C", repo, "worktree", "prune"], timeout=60)
        r = runner(["git", "-C", repo, "worktree", "add", "-q", "-B", c.branch, wt, f"origin/{c.base}"],
                   timeout=left(300))
        if r.returncode:
            return Outcome("failed", "git worktree add failed", output=tail(r.stderr, 5))

        try:
            before = vulnerable_ids(scanner, wt, c)
        except ScanError as exc:
            return Outcome("failed", str(exc))
        if not before:
            return Outcome("already_fixed", f"osv-scanner no longer reports these on origin/{c.base}")

        r = runner(claude_argv(c, ap), cwd=wt, timeout=left(float(ap.get("claude_minutes") or 15) * 60),
                   env=claude_env(env))
        ok, change = _claude_result(r)
        if not ok:
            return Outcome("failed", "Claude Code stopped with an error", output=change)

        files = changed_files(runner, wt)
        if not files:
            return Outcome("failed", "Claude Code made no change", change=change)
        extra = [f for f in files if f not in c.allowed_files]
        if extra:
            return Outcome("failed", "files outside the manifest were changed: " + ", ".join(extra[:5]),
                           change=change)
        checks = [f"Only {', '.join(files)} changed"]

        try:
            still = vulnerable_ids(scanner, wt, c)
        except ScanError as exc:
            return Outcome("failed", f"after the edit, {exc}", checks=checks, change=change)
        if still:
            return Outcome("failed", "osv-scanner still reports " + ", ".join(still), checks=checks, change=change)
        checks.append(f"osv-scanner on the branch no longer reports {', '.join(c.ids)}")

        if deadline - time.monotonic() < 90:
            return Outcome("failed", "out of time before the checks", checks=checks, change=change)
        image = c.check["image"]
        r = runner(docker_argv(c, wt, ap), timeout=left(float(ap.get("check_minutes") or 30) * 60))
        if r.returncode:
            what = "timed out" if r.returncode == 124 else f"failed (exit {r.returncode})"
            return Outcome("failed", f"{c.check_key} checks {what} in {image}", checks=checks, change=change,
                           output=tail(r.stdout + "\n" + r.stderr))
        checks.append(f"{c.check_key} checks passed in a throwaway {image} container (no credentials mounted)")

        r = runner(["git", "-C", wt, "add", "--", *files], timeout=60)
        if r.returncode == 0:
            r = runner(["git", "-C", wt, "commit", "-q", "-m", commit_message(c, checks)], timeout=60)
        if r.returncode:
            return Outcome("failed", "git commit failed", checks=checks, change=change, output=tail(r.stderr, 5))
        assert BRANCH_RE.match(c.branch)  # never anything but a threatwatch/ branch
        r = runner(["git", "-C", wt, "push", "-q", "origin", f"HEAD:refs/heads/{c.branch}"], timeout=left(300))
        if r.returncode:
            return Outcome("failed", "git push failed", checks=checks, change=change, output=tail(r.stderr, 5))
        r = runner(["gh", "pr", "create", "--base", c.base, "--head", c.branch, "--title", pr_title(c),
                    "--body", pr_body(c, checks, change)], cwd=wt, timeout=left(180))
        url = (r.stdout.strip().splitlines() or [""])[-1].strip()
        if r.returncode or not PR_URL_RE.match(url):
            return Outcome("failed", f"branch {c.branch} pushed but gh pr create failed", checks=checks,
                           change=change, output=tail(r.stderr, 5))
        return Outcome("pr_open", "", pr_url=url, checks=checks, change=change)
    finally:
        if Path(wt).exists():
            r = runner(["git", "-C", repo, "worktree", "remove", "--force", wt], timeout=120)
            if r.returncode:
                shutil.rmtree(wt, ignore_errors=True)
        runner(["git", "-C", repo, "worktree", "prune"], timeout=60)


# ---------- bookkeeping ----------

def attempted(conn) -> set[tuple]:
    return {tuple(r) for r in conn.execute(
        "SELECT repo, ecosystem, package, version, lockfile, target FROM patches")}


def refresh_prs(conn, runner) -> list[str]:
    """Mark automatic PRs merged or closed on GitHub."""
    notes = []
    for r in conn.execute("SELECT id, package, target, pr_url FROM patches WHERE status='pr_open'").fetchall():
        if not PR_URL_RE.match(r["pr_url"] or ""):
            continue
        p = runner(["gh", "pr", "view", r["pr_url"], "--json", "state"], timeout=60)
        try:
            state = json.loads(p.stdout).get("state") if p.returncode == 0 else None
        except (json.JSONDecodeError, AttributeError):
            state = None
        new = {"MERGED": "merged", "CLOSED": "closed"}.get(str(state))
        if new:
            conn.execute("UPDATE patches SET status=?, updated_at=? WHERE id=?", (new, now_iso(), r["id"]))
            log.info("autopatch: #%s %s -> %s is %s", r["id"], r["package"], r["target"], new)
    conn.commit()
    return notes


def expire_stale(conn, ap: dict, now: datetime | None = None) -> list[str]:
    """A run killed mid-patch (e.g. by the 60-minute cron limit) leaves a 'running' row."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(minutes=float(ap.get("max_minutes") or 50) + 15)).replace(microsecond=0).isoformat()
    notes = []
    for r in conn.execute("SELECT id, package, version, target FROM patches WHERE status='running' AND updated_at < ?",
                          (cutoff,)).fetchall():
        conn.execute("UPDATE patches SET status='failed', detail=?, updated_at=? WHERE id=?",
                     ("interrupted: the run did not finish", now_iso(), r["id"]))
        notes.append(f"ThreatWatch auto-patch: the run for {r['package']} {r['version']} → {r['target']} "
                     f"was interrupted and opened no PR. To retry: tw patch retry {r['id']}")
    conn.commit()
    return notes


def message(c: Candidate, pid: int, o: Outcome) -> str:
    adv = ", ".join(f"{v['id']}" + (f" ({v['severity']})" if _sev(v.get("severity")) else "") for v in c.vulns)
    if o.status == "pr_open":
        lines = [f"ThreatWatch auto-patch: PR opened for {c.describe()}", f"- Fixes: {adv}",
                 *[f"- {x}" for x in o.checks], f"- PR: {o.pr_url}",
                 "Review it before merging; merging and deploying stay manual."]
    elif o.status == "already_fixed":
        lines = [f"ThreatWatch auto-patch: no PR needed for {c.describe()}",
                 f"- {o.reason}; the checkout ThreatWatch scans is behind origin."]
    elif o.status == "rejected":
        lines = [f"ThreatWatch auto-patch: skipped {c.describe()}", f"- Reason: {o.reason}",
                 f"- To retry after fixing config.yaml: tw patch retry {pid}"]
    else:
        lines = [f"ThreatWatch auto-patch: no PR for {c.describe()}", f"- Fixes needed: {adv}",
                 f"- Reason: {o.reason}", *[f"- {x}" for x in o.checks]]
        if o.output:
            lines += ["- Last output:", *[f"    {l}" for l in o.output.splitlines()[-8:]]]
        lines.append(f"Not retried automatically. To retry: tw patch retry {pid}")
    return "\n".join(lines)


def run_once(conn, cfg, runner=run_cmd, scanner=run_osv, env: dict | None = None,
             worktrees: Path | None = None, now: datetime | None = None) -> str:
    ap = cfg.get("autopatch") or {}
    if not ap.get("enabled"):
        log.info("autopatch: disabled in config.yaml")
        return SILENT
    started = time.monotonic()
    deadline = started + float(ap.get("max_minutes") or 50) * 60
    notes = expire_stale(conn, ap, now)
    if conn.execute("SELECT 1 FROM patches WHERE status='pr_open' LIMIT 1").fetchone():
        notes += refresh_prs(conn, runner)
    open_n = conn.execute("SELECT COUNT(*) FROM patches WHERE status IN ('pr_open','running')").fetchone()[0]
    if open_n >= int(ap.get("max_open_prs") or 3):
        log.info("autopatch: %d automatic PRs open (max %s); nothing started", open_n, ap.get("max_open_prs"))
        return "\n\n".join(notes) or SILENT
    done = attempted(conn)
    todo = [c for c in candidates(conn, cfg)[0] if c.key not in done]
    if not todo:
        log.info("autopatch: no new candidates")
        return "\n\n".join(notes) or SILENT
    c = todo[0]
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO patches (repo, ecosystem, package, version, lockfile, target, vuln_ids, branch, status, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,'running',?,?)",
        (c.repo, c.ecosystem, c.package, c.version, c.lockfile, c.target, json.dumps(c.ids), c.branch, ts, ts))
    pid = cur.lastrowid
    conn.commit()
    log.info("autopatch: #%s starting %s", pid, c.describe())
    try:
        wt_base = Path(worktrees or ap.get("worktree_dir") or WORKTREES).expanduser()
        o = patch(c, pid, ap, runner, scanner, env, deadline, wt_base)
    except Exception as exc:  # noqa: BLE001 - record it, never leave the row 'running'
        log.exception("autopatch: #%s crashed", pid)
        o = Outcome("failed", f"unexpected error: {type(exc).__name__}: {redact(str(exc))[:200]}")
    conn.execute("UPDATE patches SET status=?, detail=?, pr_url=?, checks=?, updated_at=? WHERE id=?",
                 (o.status, o.reason or o.change, o.pr_url or None, json.dumps(o.checks), now_iso(), pid))
    conn.commit()
    log.info("autopatch: #%s %s %s %s (%.0fs)", pid, o.status, o.reason, o.pr_url, time.monotonic() - started)
    notes.append(message(c, pid, o))
    return "\n\n".join(notes)


def plan(conn, cfg) -> dict:
    """What the next runs would do. Reads the database only."""
    ap = cfg.get("autopatch") or {}
    done = attempted(conn)
    cands, skipped = candidates(conn, cfg)
    reasons: dict[str, int] = {}
    for s in skipped:
        reasons[s["reason"]] = reasons.get(s["reason"], 0) + 1
    out = []
    for c in cands:
        try:
            validate(c)
            problem = ""
        except Rejected as exc:
            problem = str(exc)
        out.append({"repo": c.repo, "ecosystem": c.ecosystem, "package": c.package, "version": c.version,
                    "target": c.target, "manifest": c.lockfile, "advisories": c.ids, "branch": c.branch,
                    "check": c.check_key or None, "already_attempted": c.key in done,
                    **({"problem": problem} if problem else {})})
    return {"enabled": bool(ap.get("enabled")), "max_open_prs": ap.get("max_open_prs"),
            "open_prs": conn.execute("SELECT COUNT(*) FROM patches WHERE status='pr_open'").fetchone()[0],
            "candidates": out, "skipped": reasons}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="threatwatch.sh --autopatch", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--plan", action="store_true", help="print what would be patched (JSON) and change nothing")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    setup_logging(C.LOG_PATH, args.verbose)
    cfg = C.load_config()
    conn = connect(C.DB_PATH)
    if args.plan:
        print(json.dumps(plan(conn, cfg), indent=2, ensure_ascii=False))
        return 0
    try:
        out = run_once(conn, cfg)
    except Exception as exc:  # noqa: BLE001
        log.exception("autopatch run failed")
        out = (f"ThreatWatch auto-patch: the run failed ({type(exc).__name__}: {redact(str(exc))[:300]}). "
               f"See data/threatwatch.log.")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

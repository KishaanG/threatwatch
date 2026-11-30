"""Paths, config.yaml / repos.yaml and .env loading."""
from __future__ import annotations

import os
from pathlib import Path

import yaml
from dotenv import dotenv_values

ROOT = Path(os.environ.get("THREATWATCH_HOME", Path(__file__).resolve().parent.parent))
CONFIG_PATH = Path(os.environ.get("THREATWATCH_CONFIG", ROOT / "config.yaml"))
# Registered repos live in their own gitignored file so paths, deploy notes and test
# commands for private codebases never land in the (public) repo.
REPOS_PATH = Path(os.environ.get("THREATWATCH_REPOS", ROOT / "repos.yaml"))
DATA_DIR = Path(os.environ.get("THREATWATCH_DATA", ROOT / "data"))
DB_PATH = DATA_DIR / "intel.db"
LOG_PATH = DATA_DIR / "threatwatch.log"
LATEST_PATH = DATA_DIR / "latest.json"
DIGEST_PATH = DATA_DIR / "digest.json"

DEFAULTS = {
    "thresholds": {"cvss": 9.0, "epss": 0.3, "max_output": 30, "max_item_age_days": 14},
    "keywords": ["zero-day", "actively exploited", "RCE", "supply chain", "ransomware", "wormable"],
    "collectors": {},
    "feeds": [],
    "repos": [],
    "cache_retention_hours": 24,
    "digest_hours": 24,
    "digest_max": 15,
    "digest_keywords": ["zero-day", "0-day", "actively exploited", "exploited in the wild", "active exploitation",
                        "supply chain", "ransomware"],
    # Auto-patch (threatwatch.sh --autopatch). Repos opt in with their own `autopatch` block.
    "autopatch": {"enabled": False, "max_open_prs": 3, "max_minutes": 50, "claude_minutes": 15,
                  "claude_max_turns": 30, "check_minutes": 30, "model": "opus",
                  "docker_memory": "3g", "docker_cpus": "2"},
}


def load_config(path: Path | None = None, repos_path: Path | None = None) -> dict:
    """config.yaml over DEFAULTS, with `repos` from repos.yaml. Repos still listed in
    config.yaml (older layout) are kept unless repos.yaml lists the same path."""
    path = Path(path or CONFIG_PATH)
    cfg = {}
    if path.exists():
        cfg = yaml.safe_load(path.read_text()) or {}
    out = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
           for k, v in DEFAULTS.items()}
    for k, v in cfg.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k].update(v)
        elif v is not None:
            out[k] = v
    out["repos"] = list(out.get("repos") or [])
    rpath = Path(repos_path or REPOS_PATH)
    if rpath.exists():
        listed = (yaml.safe_load(rpath.read_text()) or {}).get("repos") or []
        key = lambda r: str(Path(str(r.get("path", ""))).expanduser().resolve())  # noqa: E731
        seen = {key(r) for r in listed if isinstance(r, dict)}
        out["repos"] = [r for r in listed if isinstance(r, dict)] + \
                       [r for r in out["repos"] if isinstance(r, dict) and key(r) not in seen]
    return out


def collector_cfg(cfg: dict, name: str) -> dict:
    return (cfg.get("collectors") or {}).get(name) or {}


def load_secrets() -> dict:
    """Secrets come only from .env (or the process environment)."""
    env_file = ROOT / ".env"
    vals = dict(dotenv_values(env_file)) if env_file.exists() else {}
    for key in ("ABUSECH_KEY", "NVD_API_KEY"):
        if os.environ.get(key):
            vals[key] = os.environ[key]
    return {k: v for k, v in vals.items() if v}

"""Scratch space under data/tmp/ and its retention sweep.

Collectors that stream large downloads to disk write under data/tmp/<name>/
and delete their file as soon as they finish. The sweep removes anything older
than `cache_retention_hours` (config.yaml, default 24) so leftovers from a
crashed run never accumulate. Run it standalone with:

    python -m threatwatch.cache
"""
from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path

from . import config as C

log = logging.getLogger("threatwatch.cache")
DEFAULT_RETENTION_HOURS = 24.0


def tmp_root() -> Path:
    return Path(C.DATA_DIR) / "tmp"


def retention_hours(cfg: dict | None) -> float:
    try:
        return float((cfg or {}).get("cache_retention_hours", DEFAULT_RETENTION_HOURS))
    except (TypeError, ValueError):
        return DEFAULT_RETENTION_HOURS


def sweep(root: Path | None = None, hours: float = DEFAULT_RETENTION_HOURS, now: float | None = None) -> int:
    """Delete files (and symlinks, never followed) under root whose mtime is older
    than `hours`. Empty sub-directories left behind are removed too. Returns the
    number of files deleted."""
    root = Path(root or tmp_root())
    if not root.is_dir() or root.is_symlink():
        return 0
    cutoff = (time.time() if now is None else now) - hours * 3600
    removed = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        for name in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            p = os.path.join(dirpath, name)
            try:
                if os.lstat(p).st_mtime < cutoff:
                    os.unlink(p)
                    removed += 1
            except FileNotFoundError:
                continue
            except OSError as exc:
                log.warning("cache sweep: cannot remove %s: %s", name, type(exc).__name__)
        if dirpath != str(root):
            try:
                os.rmdir(dirpath)  # only succeeds when empty
            except OSError:
                pass
    if removed:
        log.info("cache sweep: removed %d stale file(s) from %s", removed, root)
    return removed


def main() -> int:
    from .util import setup_logging
    setup_logging(C.LOG_PATH)
    try:
        sweep(hours=retention_hours(C.load_config()))
    except Exception as exc:  # noqa: BLE001 - never block a run on housekeeping
        log.error("cache sweep failed: %s", type(exc).__name__)
    return 0


if __name__ == "__main__":
    sys.exit(main())

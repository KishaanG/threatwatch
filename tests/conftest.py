import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FIX = ROOT / "tests" / "fixtures"

# Never touch the real data/ directory from tests.
os.environ.setdefault("THREATWATCH_DATA", "/nonexistent-threatwatch-test-data")

from threatwatch.db import connect  # noqa: E402


def fixture_text(name: str) -> str:
    return (FIX / name).read_text()


def fixture_json(name: str):
    return json.loads(fixture_text(name))


@pytest.fixture
def conn():
    c = connect(":memory:")
    yield c
    c.close()


@pytest.fixture
def repo_dir(tmp_path):
    """Copy of the fixture repo outside any git checkout."""
    import shutil
    dst = tmp_path / "demo-repo"
    shutil.copytree(FIX / "repo", dst)
    return dst


@pytest.fixture
def osv_report(repo_dir):
    return json.loads(fixture_text("osv.json").replace("{ROOT}", str(repo_dir)))


@pytest.fixture
def cfg(repo_dir):
    # Fixture items are dated 2026-11-19/20; keep them inside the age window whenever tests run.
    age = (datetime.now(timezone.utc) - datetime(2026, 11, 1, tzinfo=timezone.utc)).days + 14
    return {
        "thresholds": {"cvss": 9.0, "epss": 0.3, "max_output": 30, "max_item_age_days": age},
        "keywords": ["zero-day", "actively exploited", "RCE", "supply chain", "ransomware", "wormable"],
        "collectors": {"nvd": {"min_cvss": 9.0}},
        "feeds": [{"name": "Example", "url": "https://news.example.invalid/feed"}],
        "repos": [{"path": str(repo_dir), "note": "test deploy"}],
    }

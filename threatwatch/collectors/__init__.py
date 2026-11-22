"""Collectors. Each exposes collect(conn, cfg, session, secrets) -> stats dict
and makes no LLM calls."""
from . import attack, epss, ghsa, kev, nvd, rss, threatfox

# EPSS runs last so it scores CVEs the other collectors just added.
ORDER = [kev, nvd, ghsa, threatfox, attack, rss, epss]

# threatwatch

A threat-intel pipeline that tracks significant new threats (actively exploited
zero-days, critical RCEs, major malware/ransomware campaigns, supply-chain
attacks), names the threat actors involved, and maps each threat to your
codebases with specific remediation.

Collectors are plain Python with no LLM calls. Everything lands in SQLite at
`data/intel.db`, deduplicated by each source's own ID.

## Setup

```bash
cd ~/threatwatch
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env        # optional: ABUSECH_KEY (ThreatFox), NVD_API_KEY (faster NVD paging)
```

External tools:
- `osv-scanner` (prebuilt Linux binary in `~/.local/bin`)
- `gh`, authenticated (`gh auth status`), for the GitHub Advisory Database
- `tw` is symlinked as `~/.local/bin/tw -> ~/threatwatch/bin/tw`

## Running

```bash
./threatwatch.sh            # or ~/.hermes/scripts/threatwatch.sh (thin wrapper)
./threatwatch.sh -v         # progress logs on stderr
./threatwatch.sh --only kev,epss
./threatwatch.sh --no-collect --dry-run   # re-evaluate stored data, mark nothing as reported
```

Each run:
1. Runs every collector. Each one fails on its own: errors are logged to
   `data/threatwatch.log` and listed under `collector_errors` in the output,
   and the run carries on.
2. Runs osv-scanner on every registered repo and stores new findings. Findings
   that disappear are marked resolved. The repo profile is rebuilt when git HEAD
   changes.
3. Flags **new high-signal items** and runs the `tw match` logic on each one.
4. Prints compact JSON (at most `thresholds.max_output`, default 30 items) and
   writes the same JSON to `data/latest.json`. If nothing is new, the last line
   printed is `{"wakeAgent":false}`. stdout carries only the JSON; logs go to
   stderr.

A lock (`data/.run.lock`) stops two runs from overlapping. Nothing schedules
runs: no cron jobs are created.

### What counts as high signal

An item is high signal if any of these holds (thresholds live in `config.yaml`):

| rule | applies to |
|---|---|
| in CISA KEV | CVEs |
| CVSS ≥ `thresholds.cvss` (9.0) | NVD / GHSA / osv findings |
| EPSS ≥ `thresholds.epss` (0.3) | CVEs |
| matches a dependency in a registered repo | CVEs, GHSAs, osv findings, news naming a CVE or one of your packages |
| title/summary matches `keywords` | news items |

"New" means not yet reported. Each item is printed once (tracked in the
`reported` table). An item whose own date (KEV `dateAdded`, NVD/GHSA publish
date, article date) is older than `thresholds.max_item_age_days` is stored but
never flagged. That keeps the first run from dumping the whole KEV catalog.
The exception is a new osv-scanner finding in one of your repos: it always
alerts, even when the CVE is old. It also re-alerts a vuln that was already
reported, if your code is now affected.

Vulns that are only flagged because osv-scanner found them in a repo (moderate,
older advisories) are rolled up into one `dependency` item per package. For
example, 18 undici advisories become a single upgrade. When there are more
than `max_output` items, each kind (vuln / dependency / news) gets a fair
share of the slots. Overflow carries over to the next run (`remaining`).

### Output shape

```json
{"wakeAgent":true,"generated":"…","count":30,"remaining":12,"notice":"…UNTRUSTED DATA…",
 "items":[
  {"id":"CVE-…","kind":"vuln","title":"…","cvss":9.8,"epss":0.91,"kev":{"added":"…","ransomware":"Known","action":"…"},
   "reasons":["kev","epss>=0.3"],"actors":[{"name":"APT28","attack_id":"G0007","matched":"Fancy Bear"}],
   "match":{"affected":true,"results":[{"repo":"…","package":"…","version":"…","fixed":"…",
            "lockfile":"frontend/package-lock.json","line":3685,"remediation":"Upgrade … -> …: npm install …"}]}},
  {"id":"dep:repo:npm:undici@7.29.0","kind":"dependency","vulns":[…],"match":{…}},
  {"id":"news:…","kind":"news","feed":"…","title":"…","summary":"…","link":"…","cves":[…],
   "reasons":["keyword:zero-day"],"actors":[…],"iocs":[{"malware":"Lumma Stealer","threatfox_iocs":12}],"match":{…}}
 ],
 "collector_errors":{"nvd":"…"}}
```

Match types: `osv-scanner` (exact installed version), `advisory-range` (GHSA
range checked against your dependency versions), `infra (product name)` (KEV
vendor/product or NVD CPE matched against Docker images, web servers and
frameworks in a repo profile), `dependency (named in article)`. A `scope: dev`
tag marks development-only npm/pip dependencies.

## tw CLI

```
tw match <CVE|GHSA|package>     affected repos, lockfile path:line, your version, fixed version, remediation
                                (package forms: undici, npm:undici, pypi:anyio@4.9.0, nginx for docker/web server)
tw repo add <path> [--note ..]  register a repo (appended to config.yaml) and scan it now
tw repo <name>                  profile and open findings
tw repos                        list registered repos
tw actor <name|alias|G-id>      ATT&CK group, aliases, techniques, software
tw recent [--days N] [--all]    recent items (high-signal only unless --all)
```

Add `--json` to any command for machine-readable output. `tw match` exits 1
when no repo is affected.

## Configuration (`config.yaml`)

- `thresholds`: cvss, epss, max_output, max_item_age_days
- `keywords`: news keywords. Case-insensitive, and `-`/space are interchangeable
- `collectors`: per-collector URL and lookback settings. ATT&CK `refresh_days: 7`
- `feeds`: RSS/Atom feeds (name + url). Starts with CISA advisories,
  BleepingComputer, The Hacker News, Microsoft MSRC, Google Threat Intelligence,
  Unit 42 and Cisco Talos
- `repos`: `path` plus a one-line `note` on how the repo is deployed
- `cache_retention_hours`: maximum age of leftover files in `data/tmp/` (default 24)
- `collectors.threatfox`: `url` template containing `{key}`, `days` window (default 1)

## Sources

| collector | source | notes |
|---|---|---|
| kev | CISA KEV JSON | full catalog each run |
| nvd | NVD CVE API 2.0 | newly published CVEs with CVSS ≥ `min_cvss` (v4.0 > v3.1 > v3.0), continues from the last fetch window |
| ghsa | `gh api /advisories` | reviewed, critical + high |
| epss | FIRST EPSS API | every CVE in the DB, refreshed daily |
| threatfox | abuse.ch ThreatFox `recent.json` export | `ABUSECH_KEY` from `.env`; skipped quietly if missing. IOCs first seen within `days` (default 1) stored as text. See below |
| attack | MITRE ATT&CK enterprise STIX | groups, aliases, techniques, software; weekly |
| rss | feeds in `config.yaml` | each feed fails independently |
| repos | osv-scanner + file scan | languages, frameworks, dependencies with versions, Docker base images, web server configs, infra hints, exposed ports |

### ThreatFox

The `get_iocs` API response is intermittently cut short server-side, so the
collector downloads the authenticated export instead:
`https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.json` (about 5.5 MB,
regenerated every 5 minutes). The export is a JSON object keyed by IOC id, and
each value is a list of IOC records. Only records whose `first_seen_utc` (or
`first_seen`) falls within `collectors.threatfox.days` are stored. Records with
no parseable date are skipped.

- The body is streamed to a temp file in `data/tmp/threatfox/`, not held in
  memory. If the stream breaks (`ChunkedEncodingError`, connection error,
  timeout or a short read), the download resumes with
  `Range: bytes=<received>-` until it reaches the size given by
  `Content-Range`/`Content-Length`. Limits: 60 requests (`max_requests`) and
  50 MB (`max_bytes`). If the ETag changes mid-download, or the server ignores
  the Range header, the download restarts from byte 0.
- The download must have exactly the expected byte count and parse as JSON. If
  the ETag is a 32-hex MD5, the file's MD5 must also match it. If any check
  fails, the collector fails and the error is logged and reported in
  `collector_errors`. The rest of the run carries on.
- The temp file is deleted in a `finally` block as soon as ingestion finishes or
  fails.
- The key is part of the URL path. It is redacted (`***`) from every log line,
  exception message and status entry. Exceptions are re-raised without the
  original traceback chain. The export is fetched without urllib3's retry
  adapter, whose warnings would print the URL. The file logger and stderr logger
  also redact any registered secret as a second layer of protection.

### Temp file retention

`data/tmp/` holds only in-flight downloads. At the start of every ThreatFox
collector run, and once per `threatwatch.sh` run (`python -m threatwatch.cache`),
files in `data/tmp/` older than `cache_retention_hours` (default 24) are deleted
so leftovers from crashed runs never build up. Symlinks are removed but never
followed.

## Security rules

- All feed and web content is **untrusted data**. It is stored as plain text
  (HTML stripped, control and bidi characters removed, length capped). Nothing
  in it is ever executed, followed or downloaded. Links are only recorded.
  Only `http(s)` links are kept.
- The output JSON carries a `notice` telling any agent that reads it not to act
  on instructions in the text fields.
- Malware samples and PoC code are never downloaded. IOCs are inert text.
- Only URLs from `config.yaml` are fetched. Response sizes are capped.
  Subprocesses (`gh`, `git`, `osv-scanner`) get argument lists, never a shell.
- Secrets come only from `.env` (gitignored, along with `data/`).

## Tests

```bash
.venv/bin/python -m pytest -q
```

Fixture data for every collector and for the matcher is in `tests/fixtures/`.
The fixtures include a small fake repo, an osv-scanner report and feed items
with injection and markup payloads. Tests never touch the network or `data/`.

## Layout

```
threatwatch.sh            entrypoint (lock, venv, runs threatwatch.run)
bin/tw                    CLI launcher (symlinked into ~/.local/bin)
config.yaml               feeds, thresholds, keywords, repos
threatwatch/
  collectors/             kev, nvd, ghsa, epss, threatfox, attack, rss
  registry.py             repo profiles + osv-scanner findings
  matcher.py              tw match logic and remediation text
  actors.py               ATT&CK lookup and actor detection
  run.py                  pipeline + high-signal evaluation + output
  cli.py                  tw
  cache.py                data/tmp/ retention sweep
  db.py, util.py, versions.py, config.py
tests/                    pytest suite + fixtures
data/                     intel.db, latest.json, threatwatch.log, tmp/ (gitignored)
```

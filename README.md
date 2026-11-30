# threatwatch

A threat-intel pipeline that tracks significant new threats (actively exploited
zero-days, critical RCEs, major malware/ransomware campaigns, supply-chain
attacks), names the threat actors involved, and maps each threat to your
codebases with specific remediation.

Collectors are plain Python with no LLM calls. Everything lands in SQLite at
`data/intel.db`, deduplicated by each source's own ID. An auto-patch stage opens
a pull request for each vulnerable non-dev dependency once the fix has been
verified (see [Auto-patch](#auto-patch)).

## Setup

```bash
cd ~/threatwatch
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env        # optional: ABUSECH_KEY (ThreatFox), NVD_API_KEY (faster NVD paging)
cp repos.example.yaml repos.yaml   # the codebases to watch (or: tw repo add <path> --note "...")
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
./threatwatch.sh --digest             # daily digest of significant items that match no repo
./threatwatch.sh --digest --dry-run   # same, but mark nothing as digested
./threatwatch.sh --autopatch          # open one verified PR for the next vulnerable non-dev dependency
./threatwatch.sh --autopatch --plan   # what it would patch next (JSON); changes nothing
```

Each run:
1. Runs every collector. Each one fails on its own: errors are logged to
   `data/threatwatch.log` and listed under `collector_errors` in the output,
   and the run carries on.
2. Runs osv-scanner on every registered repo and stores new findings. Findings
   that disappear are marked resolved. The repo profile is rebuilt when git HEAD
   changes.
3. Flags **new high-signal items** and runs the `tw match` logic on each one.
4. **Wakes only on a match.** Prints `{"wakeAgent":true,…}` only when at least
   one new high-signal item affects a registered repo (`match.affected` /
   non-empty `match.results`, which includes every new osv-scanner finding).
   Only those matched items are printed (at most `thresholds.max_output`,
   default 30) and written to `data/latest.json`, and only they are marked as
   reported. Otherwise the last line printed is `{"wakeAgent":false}`.
   Unmatched high-signal items stay stored and unreported; they are what the
   daily digest summarises. stdout carries only the JSON; logs go to stderr
   (the log records how many unmatched items were left for the digest).

A lock (`data/.run.lock`) stops two runs from overlapping; auto-patch runs take
their own lock (`data/.autopatch.lock`) so a long patch never blocks a scan.
The repo itself creates no cron jobs: Hermes schedules the runs (3-hourly match
run, 8am digest, hourly auto-patch).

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

### Daily digest

`threatwatch.sh --digest` (or `tw digest`) prints compact JSON of significant
items from the last `digest_hours` (24) that match **no** registered repo and
were not in an earlier digest, also written to `data/digest.json`. It
evaluates stored data only (the normal runs keep the DB fresh); add
`--collect` to run the collectors first. Significant means:

- a CISA KEV entry,
- CVSS ≥ `thresholds.cvss` with EPSS ≥ `digest_epss` (default `thresholds.epss`),
- a news item matching `digest_keywords` (zero-day, actively exploited,
  supply chain, ransomware, …).

The window uses each item's own date (date-only KEV dates cover the whole day).
Items stored late are included only if their own date is within two windows,
so a fresh database does not dump two weeks of KEV into the first digest.
Duplicates are grouped: a CVE in KEV, NVD and several news posts is one item
listing all its sources, links and the ATT&CK actors/software named. A roundup
post naming several digest CVEs is a source for each of them. CVE-less posts
with near-identical headlines are merged. Items are ranked (KEV, ransomware,
CVSS/EPSS, keyword hits, actors, number of sources) and capped at
`digest_max` (15); the rest are counted in `remaining`. Anything that matches a
repo is excluded, because the normal run alerts on it.

Included items (their CVE id and `news:` ids) go into the `digested` table and
never appear in a later digest, even when new articles about them come in.
`--dry-run` marks nothing. If nothing qualifies the last line printed is
`{"wakeAgent":false}`.

```json
{"wakeAgent":true,"kind":"digest","generated":"…","window_hours":24,"count":2,"remaining":0,"notice":"…UNTRUSTED DATA…",
 "items":[{"id":"CVE-…","title":"…","cves":["CVE-…"],"description":"…","sources":["kev","nvd","The Hacker News"],
           "actors":["APT28 (G0007)"],"software":["X-Agent"],"links":["https://nvd.nist.gov/…","https://…"],
           "reasons":["kev","keyword:ransomware"],"cvss":9.8,"epss":0.91,"kev_added":"…"}]}
```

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
tag marks development-only npm/pip dependencies. In repos with auto-patch on,
osv-scanner and dependency results also carry `"autopatch": "eligible"` (a PR
will follow from the auto-patch run) or `"autopatch": "skipped (<reason>)"`.

## Auto-patch

`threatwatch.sh --autopatch` (hourly, as a Hermes script-only job) takes the next
open osv-scanner finding in a repo that has an `autopatch` block in
`repos.yaml` and turns it into a pull request. One candidate per run.

Eligible: not dev-only, has a fixed version, and the manifest is an npm
`package-lock.json` or a PyPI `requirements*.txt`. Findings for the same package
version are grouped; the target is the highest fixed version, so one PR clears
all of them. Highest severity goes first.

Each run:
1. Validates every field that will reach a prompt, command, branch name or PR
   body (package name, versions, advisory IDs, manifest path, base branch, check
   image). Advisory and feed text never leave the database.
2. Fetches origin and creates a fresh worktree in `~/.cache/threatwatch/worktrees/`
   (outside any checkout: osv-scanner honours `.gitignore` above the scanned path,
   and this repo ignores `data/`) on `threatwatch/<ecosystem>-<package>-<version>`
   from `origin/<base>`, not from the local checkout. osv-scanner must still
   report the advisory there; otherwise the result is "no PR needed". If
   osv-scanner did not scan the manifest at all, the run fails instead of
   treating silence as clean (before and after the edit).
3. Runs Claude Code (print mode, Opus) in the worktree with only those fields in
   the prompt. Tools: Read/Edit/Glob/Grep, plus for npm
   `npm install --package-lock-only --ignore-scripts` and `npm ls`. Denied: web,
   curl/wget, git commit/push, gh, docker, npm run/ci/test, pip/python, `.env`,
   `~/.hermes`, `~/.config/gh`, `~/.ssh`. User-level Claude settings are not loaded
   (`--setting-sources project`, `--strict-mcp-config`). The sign-in token comes
   from the environment or the `ANTHROPIC_TOKEN` line of `~/.hermes/.env`;
   ThreatWatch's own keys are removed from its environment.
4. Checks the result itself: only the manifest/lockfile changed, osv-scanner no
   longer reports the advisories, and the check configured for that directory
   passes in `docker run --rm --user <uid> --cap-drop ALL --security-opt
   no-new-privileges` with only the worktree mounted at `/src` (no home
   directory, git config, gh token or Claude login). No configured check = no PR.
5. Commits, pushes only `refs/heads/threatwatch/...`, opens the PR with
   `gh pr create`, removes the worktree. It never merges or deploys.

stdout is a plain-text message for the Threat Watch room (PR opened, no PR and
why, or no PR needed), or `{"wakeAgent":false}` when there is nothing to do. The
`patches` table records every attempt; a candidate is never retried
automatically (`tw patch retry <id>`). At most `autopatch.max_open_prs` (3)
automatic PRs are open at once; open PRs are refreshed with `gh pr view` and
marked merged/closed. A run that is killed mid-patch is reported on the next
run. Budget per run: `max_minutes` 50 (Hermes stops cron scripts at 60),
`claude_minutes` 15, `check_minutes` 30.

## tw CLI

```
tw match <CVE|GHSA|package>     affected repos, lockfile path:line, your version, fixed version, remediation
                                (package forms: undici, npm:undici, pypi:anyio@4.9.0, nginx for docker/web server)
tw repo add <path> [--note ..]  register a repo (appended to repos.yaml) and scan it now
tw repo <name>                  profile and open findings
tw repos                        list registered repos
tw actor <name|alias|G-id>      ATT&CK group, aliases, techniques, software
tw recent [--days N] [--all]    recent items (high-signal only unless --all)
tw digest [--dry-run] [--hours N]  daily digest JSON (same as threatwatch.sh --digest)
tw patches                      auto-patch attempts, status and PR links
tw patch plan                   what auto-patch would patch next, and what it skips (changes nothing)
tw patch retry <id>             clear attempt <id> so the next auto-patch run tries it again
```

Add `--json` to any command for machine-readable output. `tw match` exits 1
when no repo is affected.

## Configuration

`config.yaml` (committed):

- `thresholds`: cvss, epss, max_output, max_item_age_days
- `keywords`: news keywords. Case-insensitive, and `-`/space are interchangeable
- `digest_hours` (24), `digest_max` (15), `digest_epss` (0.3), `digest_keywords`: daily digest
- `collectors`: per-collector URL and lookback settings. ATT&CK `refresh_days: 7`
- `feeds`: RSS/Atom feeds (name + url). Starts with CISA advisories,
  BleepingComputer, The Hacker News, Microsoft MSRC, Google Threat Intelligence,
  Unit 42 and Cisco Talos
- `autopatch`: `enabled`, `max_open_prs`, `max_minutes`, `claude_minutes`,
  `check_minutes`
- `cache_retention_hours`: maximum age of leftover files in `data/tmp/` (default 24)
- `collectors.threatfox`: `url` template containing `{key}`, `days` window (default 1)

`repos.yaml` (gitignored, so private paths, deploy notes and test commands never
reach the repository; format and an example in `repos.example.yaml`;
`THREATWATCH_REPOS` overrides the path):

- `repos`: each entry is a `path` plus a one-line `note` on how the repo is
  deployed, and an optional `autopatch` block (`base` branch, `checks` per
  manifest directory: `image`, `workdir`, `run`). Entries still listed under
  `repos:` in `config.yaml` (older layout) keep working.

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
- Both the match output and the digest JSON carry a `notice` telling any agent that reads it not to act
  on instructions in the text fields.
- Malware samples and PoC code are never downloaded. IOCs are inert text.
- Only URLs from `config.yaml` are fetched. Response sizes are capped.
  Subprocesses (`gh`, `git`, `osv-scanner`) get argument lists, never a shell.
- Secrets come only from `.env` (gitignored, along with `data/`). Auto-patch also
  reads the Claude Code sign-in token (`ANTHROPIC_TOKEN` in `~/.hermes/.env`) and
  registers it for redaction.
- Auto-patch: validated fields only reach Claude Code; it can change only the
  manifest/lockfile; osv-scanner and the repo's checks (in a credential-free
  container) must pass before a PR exists; it pushes only `threatwatch/`
  branches and never merges or deploys.

## Tests

```bash
.venv/bin/python -m pytest -q
```

Fixture data for every collector and for the matcher is in `tests/fixtures/`.
The fixtures include a small fake repo, an osv-scanner report and feed items
with injection and markup payloads. Tests never touch the network or `data/`.

## Layout

```
threatwatch.sh            entrypoint (lock, venv, runs threatwatch.run or, with --autopatch, threatwatch.autopatch)
bin/tw                    CLI launcher (symlinked into ~/.local/bin)
config.yaml               feeds, thresholds, keywords, auto-patch settings
repos.example.yaml        format for repos.yaml (registered codebases; gitignored)
threatwatch/
  collectors/             kev, nvd, ghsa, epss, threatfox, attack, rss
  registry.py             repo profiles + osv-scanner findings
  matcher.py              tw match logic and remediation text
  actors.py               ATT&CK lookup and actor detection
  run.py                  pipeline + high-signal evaluation + output
  autopatch.py            auto-patch stage: candidates, validation, guarded edit, checks, PR
  cli.py                  tw
  cache.py                data/tmp/ retention sweep
  db.py, util.py, versions.py, config.py
tests/                    pytest suite + fixtures
data/                     intel.db, latest.json, digest.json, threatwatch.log, tmp/ (gitignored)
~/.cache/threatwatch/worktrees/   auto-patch worktrees (removed after each run)
```

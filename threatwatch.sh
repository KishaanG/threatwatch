#!/usr/bin/env bash
# threatwatch entrypoint: run all collectors, scan repos, print new high-signal
# items that affect a registered repo (with tw match results) as compact JSON,
# also written to data/latest.json. When no new item matches a repo the last
# line printed is {"wakeAgent": false}.
#   --digest [--dry-run]  daily digest of significant items that match no repo
#                         (stored data; add --collect to collect first) -> data/digest.json
#   --autopatch [--plan]  open one PR for the next vulnerable non-dev dependency
#                         (plain-text result, or {"wakeAgent":false} when there is nothing to do)
set -uo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "$ROOT" || exit 1
mkdir -p data
export PATH="$HOME/.local/bin:$PATH"

MODULE=threatwatch.run
LOCK=data/.run.lock
if [ "${1:-}" = "--autopatch" ]; then
  shift
  MODULE=threatwatch.autopatch
  LOCK=data/.autopatch.lock  # its own lock: a long patch run never blocks a scan
fi

# One run of each kind at a time.
exec 9>"$LOCK"
if ! flock -n 9; then
  echo '{"error":"another threatwatch run is in progress"}' >&2
  echo '{"wakeAgent":false}'
  exit 0
fi

if [ ! -x .venv/bin/python ]; then
  echo '{"error":"missing .venv; run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"}' >&2
  echo '{"wakeAgent":false}'
  exit 1
fi

# Remove leftovers older than cache_retention_hours from data/tmp/ (never fatal).
.venv/bin/python -m threatwatch.cache || true

.venv/bin/python -m "$MODULE" "$@"
rc=$?
if [ $rc -ne 0 ]; then
  echo "{\"error\":\"$MODULE exited $rc; see data/threatwatch.log\"}" >&2
  echo '{"wakeAgent":false}'
fi
exit $rc

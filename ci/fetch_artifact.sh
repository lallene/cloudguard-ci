#!/usr/bin/env bash
# Download one GitHub artifact by id through the REST API, verify its sha256 digest
# against the value returned by the API listing, then extract it safely.
# Usage: fetch_artifact.sh <artifact_id> <expected_digest sha256:...> <destination>
# Needs GH_TOKEN (actions: read) and GITHUB_REPOSITORY. curl does not forward the
# Authorization header to the storage host it is redirected to.
set -euo pipefail
id="$1"; digest="$2"; dest="$3"
[[ "$id" =~ ^[0-9]{1,20}$ ]] || { echo "invalid artifact id" >&2; exit 2; }
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "invalid digest" >&2; exit 2; }
zip="${RUNNER_TEMP:-/tmp}/artifact-$id.zip"
curl -fsSL --retry 3 --max-time 900 -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  -H 'X-GitHub-Api-Version: 2022-11-28' -o "$zip" "https://api.github.com/repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip"
python3 "$(dirname "$0")/safe_unzip.py" "$zip" "$dest" --digest "$digest"
rm -f "$zip"

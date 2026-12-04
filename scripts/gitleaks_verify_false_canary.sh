#!/usr/bin/env bash
# Prove the source-tree gitleaks config still reports a secret on a line that
# contains the word false, and that the running-guide exception is one path
# plus one exact secret. Each probe must give exactly the findings it names.
#
# Scans use --source . from inside the tree. Gitleaks then reports paths
# relative to that directory, which is what the anchored allowlist matches.
# An absolute --source would report absolute paths and miss ^docs/...$.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
gitleaks=${GITLEAKS_BIN:-gitleaks}
# CI sets RVC_GITLEAKS_CONFIG to the strict copy of .gitleaks.toml.
config="${RVC_GITLEAKS_CONFIG:-$root/.gitleaks.toml}"

if ! command -v "$gitleaks" >/dev/null 2>&1; then
  echo "gitleaks is not on PATH (set GITLEAKS_BIN to override)" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# probe LABEL PATH LINE [SECRET...]: scan one file that holds LINE. The findings
# must be exactly one generic-api-key finding for each SECRET.
probe() {
  local label=$1 path=$2 line=$3
  shift 3
  local src=$tmp/$label report=$tmp/$label.json
  mkdir -p "$src/$(dirname "$path")"
  printf '%s\n' "$line" > "$src/$path"
  (
    cd "$src"
    "$gitleaks" detect --no-git --source . --config "$config" \
      --ignore-gitleaks-allow \
      --report-format json --report-path "$report" --no-banner --exit-code 0 > /dev/null
  ) || {
    echo "$label: gitleaks did not finish" >&2
    exit 1
  }
  python3 - "$label" "$report" "$path" "$@" << 'PY'
import json, sys
label, report, path, *secrets = sys.argv[1:]
with open(report, encoding="utf-8") as handle:
    found = sorted((f["File"], f["RuleID"], f["Secret"]) for f in json.load(handle))
want = sorted((path, "generic-api-key", secret) for secret in secrets)
if found != want:
    raise SystemExit(f"{label}: found {found}, want {want}")
PY
}

# The token is assembled here so this script is not itself a source finding.
part_a='k7Qm9pL2xV8nR4'
part_b='wT6yH3cB5dF1aE0sZ'
secret="${part_a}${part_b}"
sample='0x97f1d3a731...db22c6bb'
guide='docs/running-guide.md'
key="api_key = \"$secret\""
sample_key="api_key = \"$sample\""

probe code-false-line sample.rs "let $key; // verify=false" "$secret"

# The allowed value is allowed on the running-guide path only.
probe guide-sample "$guide" "$sample_key"
probe sample-other-path note.md "$sample_key" "$sample"
probe guide-nested-path "crates/x/$guide" "$sample_key" "$sample"

# Every other secret on that path is a finding, also next to the allowed value.
probe guide-other-secret "$guide" "$key" "$secret"
probe guide-same-line "$guide" "$sample_key; $key" "$secret"
probe guide-false-line "$guide" "$key; verify=false" "$secret"
probe guide-null-line "$guide" "$key; proxy=null" "$secret"

echo "gitleaks verify=false canary: detected; running-guide allow is path plus exact value"

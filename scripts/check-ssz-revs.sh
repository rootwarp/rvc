#!/usr/bin/env bash
# Fail if a sigp SSZ git dependency is not pinned to the Lighthouse unstable
# revision. cargo-deny allows these repositories and cannot check the revision.
# This script does that check.
#
# Bash 4 or newer is required (`declare -A`). macOS /bin/bash is 3.2. When
# Homebrew bash is installed, this script runs again with that binary.
if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  # SSZ_REVS_BASH4 selects the Bash 4 binary. The default is Homebrew Bash.
  reexec="${SSZ_REVS_BASH4:-/opt/homebrew/bin/bash}"
  if [ -x "$reexec" ]; then
    exec "$reexec" "$0" "$@"
  fi
  echo "ERROR: bash 4 or newer is required" >&2
  exit 1
fi
set -euo pipefail
cd "$(dirname "$0")/.."

declare -A REV=(
  [ethereum_ssz]=974f78f421fbf70cba4e8f84e0fa28c23ad54f34
  [ssz_types]=8955d22edc7633f26fe3b5ac933facb5121d717a
  [tree_hash]=e5ea1875edddf12438506c3751cbb313f9c52d08
  [milhouse]=d67aabd2a7c405b3c16f4aaff159b137dc5b5e38
)

# Print Cargo.toml lines that name one sigp repository.
# `git ls-files` sees a git checkout. An empty list does not fall through to
# find, matching `xargs -r`. find runs when git is unavailable, or when the
# tracked manifests do not mention the repository.
cargo_toml_lines() {
  local repo="$1"
  local files=()
  local line
  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    find . -name Cargo.toml -not -path './target/*' -exec grep -h "github.com/sigp/${repo}" {} + || true
    return 0
  fi
  while IFS= read -r line; do
    [[ -n "$line" ]] && files+=("$line")
  done < <(git ls-files '*Cargo.toml' || true)
  if ((${#files[@]} == 0)); then
    return 0
  fi
  grep -h "github.com/sigp/${repo}" "${files[@]}" \
    || find . -name Cargo.toml -not -path './target/*' -exec grep -h "github.com/sigp/${repo}" {} + \
    || true
}

fail=0
[[ -f Cargo.lock ]] || { echo "ERROR: Cargo.lock must be committed"; exit 1; }
for repo in "${!REV[@]}"; do
  want=${REV[$repo]}
  short=${want:0:7}
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ $line == *"$short"* ]] || { echo "ERROR Cargo.toml: $repo not pinned to $short: $line"; fail=1; }
    [[ $line == *rev* ]] || { echo "ERROR Cargo.toml: $repo git dep without rev: $line"; fail=1; }
  done < <(cargo_toml_lines "$repo")
  while IFS= read -r src; do
    [[ -z "$src" ]] && continue
    [[ $src == *"#$want\"" ]] || { echo "ERROR Cargo.lock: $repo resolved to $src (want $want)"; fail=1; }
    if [[ $src == *"rev="* && $src != *"rev=$want#"* && $src != *"rev=$short#"* ]]; then
      echo "ERROR Cargo.lock: $repo requested rev differs: $src"
      fail=1
    fi
  done < <(grep -E "^source = \"git\\+https://github.com/sigp/${repo}(\\.git)?[?#]" Cargo.lock || true)
done
[[ $fail == 0 ]] && echo "ssz revs OK"
exit "$fail"

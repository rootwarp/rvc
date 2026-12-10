#!/usr/bin/env bash
# Tests for scripts/check-verify-cache-deps.sh.
# Run: bash scripts/tests/check-verify-cache-deps.test.sh
# Each case is a throwaway workspace of path-only crates (offline). One case runs the real repo.
# Works on bash 3.2.
#
# VERIFY_CACHE_DEPS_SKIP_REAL=1 skips the real workspace. Pytest sets it, because that
# job has no host-target cache for `cargo tree --target all`. The CI check step does not
# set it and does not set CARGO_NET_OFFLINE.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-verify-cache-deps.sh"
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# crate <ws> <name> [Cargo.toml tail...]: adds a library crate. Each tail argument is one line.
crate() {
  local ws=$1 name=$2
  shift 2
  mkdir -p "$ws/$name/src"
  : > "$ws/$name/src/lib.rs"
  {
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$name"
    for line in "$@"; do printf '%s\n' "$line"; done
  } > "$ws/$name/Cargo.toml"
}

# workspace <name> <member...>: writes the root manifest and an offline lockfile.
workspace() {
  local ws="$tmp/$1"
  shift
  local members=""
  for m in "$@"; do members="$members\"$m\", "; done
  printf '[workspace]\nresolver = "2"\nmembers = [%s]\n' "$members" > "$ws/Cargo.toml"
  cargo generate-lockfile --offline --quiet --manifest-path "$ws/Cargo.toml"
  echo "$ws/Cargo.toml"
}

passed=0 failed=0

# check <expect: pass|fail> <description> <script> <manifest> [grep pattern the output must contain]
check() {
  local expect=$1 desc=$2 script=$3 manifest=$4 want=${5:-} rc=0 out
  out=$(bash "$script" "$manifest" 2>&1) || rc=$?
  local ok=0
  if { [[ $expect == pass ]] && ((rc == 0)); } || { [[ $expect == fail ]] && ((rc != 0)); }; then ok=1; fi
  if ((ok)) && [[ -n $want ]] && ! grep -qF -- "$want" <<<"$out"; then ok=0; fi
  if ((ok)); then
    passed=$((passed + 1)); echo "ok   - $desc"
  else
    failed=$((failed + 1)); echo "FAIL - $desc (exit $rc)"; printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

ws="$tmp/ok"
crate "$ws" cl-verify-cache '[dependencies]' 'sha2 = { path = "../sha2" }' \
  '[dev-dependencies]' 'state-transition = { path = "../state-transition" }' \
  'crypto-bls = { path = "../crypto-bls" }' 'blst = { path = "../blst" }'
crate "$ws" sha2
crate "$ws" state-transition
crate "$ws" crypto-bls '[dependencies]' 'blst = { path = "../blst" }'
crate "$ws" blst
check pass "dev-dependencies only" "$script" \
  "$(workspace ok cl-verify-cache sha2 state-transition crypto-bls blst)" "deps OK"

ws="$tmp/stf"
crate "$ws" cl-verify-cache '[dependencies]' 'state-transition = { path = "../state-transition" }'
crate "$ws" state-transition
check fail "a normal state-transition dependency" "$script" \
  "$(workspace stf cl-verify-cache state-transition)" "state-transition is a normal dependency"

ws="$tmp/bls"
crate "$ws" cl-verify-cache '[dependencies]' 'crypto-bls = { path = "../crypto-bls" }'
crate "$ws" crypto-bls '[dependencies]' 'blst = { path = "../blst" }'
crate "$ws" blst
check fail "a normal crypto-bls dependency (and blst through it)" "$script" \
  "$(workspace bls cl-verify-cache crypto-bls blst)" "crypto-bls is a normal dependency"

ws="$tmp/transitive"
crate "$ws" cl-verify-cache '[dependencies]' 'other = { path = "../other" }'
crate "$ws" other '[dependencies]' 'blst = { path = "../blst" }'
crate "$ws" blst
check fail "blst through another crate" "$script" \
  "$(workspace transitive cl-verify-cache other blst)" "blst is a normal dependency"

ws="$tmp/feature"
crate "$ws" cl-verify-cache '[dependencies]' \
  'state-transition = { path = "../state-transition", optional = true }' \
  '[features]' 'stf = ["dep:state-transition"]'
crate "$ws" state-transition
check fail "behind an optional feature" "$script" \
  "$(workspace feature cl-verify-cache state-transition)" "state-transition is a normal dependency"

ws="$tmp/target"
crate "$ws" cl-verify-cache "[target.'cfg(target_os = \"fuchsia\")'.dependencies]" \
  'crypto-bls = { path = "../crypto-bls" }'
crate "$ws" crypto-bls
check fail "on another target platform" "$script" \
  "$(workspace target cl-verify-cache crypto-bls)" "crypto-bls is a normal dependency"

ws="$tmp/lookalike"
crate "$ws" cl-verify-cache '[dependencies]' 'blst-like = { path = "../blst-like" }'
crate "$ws" blst-like
check pass "a crate whose name only starts with blst" "$script" \
  "$(workspace lookalike cl-verify-cache blst-like)" "deps OK"

ws="$tmp/missing"
crate "$ws" other
check fail "no cl-verify-cache package (the check would be vacuous)" "$script" \
  "$(workspace missing other)" "want exactly one cl-verify-cache"

if [[ -z ${VERIFY_CACHE_DEPS_SKIP_REAL:-} ]]; then
  check pass "real workspace" "$script" "$repo/Cargo.toml" "deps OK"
fi

echo "# $passed passed, $failed failed"
((failed == 0))

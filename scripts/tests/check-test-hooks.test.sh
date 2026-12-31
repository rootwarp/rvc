#!/usr/bin/env bash
# Tests for scripts/check-test-hooks.sh. Run: bash scripts/tests/check-test-hooks.test.sh
# Each case is a throwaway workspace of path-only crates (offline); one runs the real repo.
# Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-test-hooks.sh"
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# shellcheck source-path=SCRIPTDIR
# shellcheck source=workspace-fixture.sh
. "$here/workspace-fixture.sh"

packages="cl-chain cl-store cl-engine cl-verify cl-p2p cl-discv5 cl-sync cl-api cl-node"
hooks='[features]
test-hooks = []'
ok="no service build turns on a test-hooks feature"

# base <ws> [store-schema features]: store-schema, and each package except cl-store and cl-p2p
# with no dependency.
base() {
  crate "$1" store-schema "${2:-$hooks}"
  for p in $packages; do
    [[ $p == cl-store || $p == cl-p2p ]] || crate "$1" "$p"
  done
}

# members [more...]: store-schema, each package, and more.
# shellcheck disable=SC2086 # the package names are words
members() { echo store-schema $packages "$@"; }

plain='store-schema = { path = "../store-schema" }'
hooked='store-schema = { path = "../store-schema", features = ["test-hooks"] }'
# cl-store as the repository has it: its own feature forwards to the hooks, and only
# dev-dependencies turn that feature on.
forwards='test-hooks = ["store-schema/test-hooks"]'
self='cl-store = { path = ".", features = ["test-hooks"] }'

ws="$tmp/dev"; base "$ws"
crate "$ws" cl-store '[features]' "$forwards" '[dependencies]' "$plain" \
  '[dev-dependencies]' "$self" "$hooked"
crate "$ws" cl-p2p '[dev-dependencies]' "$hooked" \
  'cl-store = { path = "../cl-store", features = ["test-hooks"] }'
# shellcheck disable=SC2046 # the member names are words
check pass "dev-dependencies and a feature that is off enable it" "$script" \
  "$(workspace dev $(members))" "$ok"

ws="$tmp/normal"; base "$ws"
crate "$ws" cl-store '[dependencies]' "$hooked"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a normal dependency enables it" "$script" "$(workspace normal $(members))" \
  "a normal build of cl-store turns on store-schema/test-hooks"

ws="$tmp/build"; base "$ws"
crate "$ws" cl-store '[build-dependencies]' "$hooked"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a build dependency enables it" "$script" "$(workspace build $(members))" \
  "a normal build of cl-store turns on store-schema/test-hooks"

ws="$tmp/target"; base "$ws"
crate "$ws" cl-store "[target.'cfg(target_os = \"fuchsia\")'.dependencies]" "$hooked"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a target-specific dependency enables it" "$script" "$(workspace target $(members))" \
  "a normal build of cl-store turns on store-schema/test-hooks"

ws="$tmp/transitive"; base "$ws"
crate "$ws" helper '[dependencies]' "$hooked"
crate "$ws" cl-store '[dependencies]' 'helper = { path = "../helper" }'
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a crate in between enables it" "$script" "$(workspace transitive $(members helper))" \
  "a normal build of cl-store turns on store-schema/test-hooks"

ws="$tmp/default"; base "$ws"
crate "$ws" cl-store '[features]' 'default = ["test-hooks"]' "$forwards" '[dependencies]' "$plain"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a default feature of the service enables it" "$script" \
  "$(workspace default $(members))" "a normal build of cl-store turns on store-schema/test-hooks"

ws="$tmp/schema-default"
base "$ws" '[features]
default = ["test-hooks"]
test-hooks = []'
crate "$ws" cl-store '[dependencies]' "$plain"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a default feature of store-schema enables it" "$script" \
  "$(workspace schema-default $(members))" \
  "a normal build of cl-store turns on store-schema/test-hooks"

# cl-p2p turns on the feature of cl-store, which turns on the hooks. cl-store alone is clean.
ws="$tmp/other-crate"; base "$ws"
crate "$ws" cl-store '[features]' "$forwards" '[dependencies]' "$plain"
crate "$ws" cl-p2p '[dependencies]' 'cl-store = { path = "../cl-store", features = ["test-hooks"] }'
# shellcheck disable=SC2046
manifest=$(workspace other-crate $(members))
check fail "a feature of another crate enables it" "$script" "$manifest" \
  "a normal build of cl-p2p turns on store-schema/test-hooks"
check fail "the feature of the other crate is named too" "$script" "$manifest" \
  "a normal build of cl-p2p turns on cl-store/test-hooks"
out=$(bash "$script" "$manifest" 2>&1) || true
if grep -qF "a normal build of cl-store turns on" <<<"$out"; then
  failed=$((failed + 1)); echo "FAIL - only the package that enables it is named"
else
  passed=$((passed + 1)); echo "ok   - only the package that enables it is named"
fi

# The test-hooks feature of each other crate is checked too: here the one of a service itself.
ws="$tmp/own-hooks"; base "$ws"
crate "$ws" cl-store '[features]' 'default = ["test-hooks"]' 'test-hooks = []'
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a default test-hooks feature of a service" "$script" \
  "$(workspace own-hooks $(members))" "a normal build of cl-store turns on cl-store/test-hooks"

ws="$tmp/tool"; base "$ws"
crate "$ws" cl-store '[dependencies]' "$plain"
crate "$ws" cl-p2p
crate "$ws" bn-e2e '[dependencies]' "$hooked"
# shellcheck disable=SC2046
check pass "a package that is not in the image may enable it" "$script" \
  "$(workspace tool $(members bn-e2e))" "$ok"

ws="$tmp/missing"; base "$ws"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "a package that is gone fails" "$script" \
  "$(workspace missing store-schema cl-chain cl-engine cl-verify cl-p2p cl-discv5 cl-sync cl-api cl-node)" \
  "package cl-store is not in the workspace"

ws="$tmp/renamed"; base "$ws" '[features]
hooks = []'
crate "$ws" cl-store '[dependencies]' "$plain"
crate "$ws" cl-p2p
# shellcheck disable=SC2046
check fail "store-schema without the feature fails" "$script" "$(workspace renamed $(members))" \
  "store-schema has no test-hooks feature"

# A cargo that fails (here: a stale lockfile under --locked) is not a pass.
ws="$tmp/stale"; base "$ws"
crate "$ws" cl-store
crate "$ws" cl-p2p
# shellcheck disable=SC2046
manifest=$(workspace stale $(members))
crate "$ws" cl-store '[dependencies]' 'other = { path = "../other" }'
crate "$ws" other
check fail "cargo failure is not a pass" "$script" "$manifest"

check pass "real workspace" "$script" "$repo/Cargo.toml" "$ok"

echo "# $passed passed, $failed failed"
((failed == 0))

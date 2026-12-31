#!/usr/bin/env bash
# Fail if a normal build of the beacon-node services turns on a `test-hooks` feature.
#
# `store-schema/test-hooks` gives the env itself (`WriterEnv::raw_env`), rows committed with no
# stamp (`txn::seed_unstamped`) and write transactions that a test refuses
# (`WriterEnv::fail_write_txns`). The `test-hooks` features of cl-chain, cl-chain-columns and
# cl-store are seams of the same kind. A service binary that links one ships a way round the
# stamped commit. So only a `[dev-dependencies]` entry, a feature that a normal build leaves
# off (`cl-store/test-hooks`) and `fuzz/` may turn one on.
#
# This runs `cargo tree -e normal,build,features` for the packages of the beacon-node image
# (the eight services and cl-node, the `-p` list of `Dockerfile`), with the default features of
# each and every target. Without the dev edges, cargo resolves the features as for that build,
# so a dev-dependency does not count. A normal or a build dependency, a crate in between, a
# default feature, and a feature of another crate that forwards to the hooks all count. The
# check reads the resolved feature set of each package node (`--format '{p} {f}'`) and the
# feature edge lines, for each package that has a feature of that name.
#
# One run with the whole list is the verdict: features only add, so that build has a feature
# when the build of one package has it. Only a failure runs each package again, to name it.
#
# Each package must be in the workspace, and store-schema must have the feature: a name that
# is gone or renamed fails, so that the check does not go stale without notice. Tools
# (bn-e2e, devnet-probe) and `fuzz/` are not checked. A failed or empty `cargo tree` is not a
# pass.
#
# Usage: scripts/check-test-hooks.sh [path/to/workspace/Cargo.toml]   (default: this repo)
# Env: CARGO (default `cargo`). Needs python3. Works with bash 3.2.
set -euo pipefail

manifest=${1:-"$(cd "$(dirname "$0")/.." && pwd)/Cargo.toml"}
cargo=${CARGO:-cargo}
packages="cl-chain cl-store cl-engine cl-verify cl-p2p cl-discv5 cl-sync cl-api cl-node"
feature=test-hooks

rc=0
meta=$("$cargo" metadata --locked --no-deps --format-version 1 --manifest-path "$manifest") || rc=$?
if ((rc != 0)); then
  echo "ERROR: cargo metadata failed (exit $rc)" >&2
  exit 1
fi
# shellcheck disable=SC2086 # the package names are words
printf '%s' "$meta" | python3 -I -c '
import json, sys
meta = json.load(sys.stdin)
members = set(meta["workspace_members"])
names = {p["name"]: p for p in meta["packages"] if p["id"] in members}
feature, packages = sys.argv[1], sys.argv[2:]
errors = []
schema = names.get("store-schema")
if schema is None:
    errors.append("no store-schema package in the workspace")
elif feature not in schema["features"]:
    errors.append("store-schema has no %s feature; update scripts/check-test-hooks.sh" % feature)
for package in packages:
    if package not in names:
        errors.append("package %s is not in the workspace; update scripts/check-test-hooks.sh"
                      % package)
for e in errors:
    print("ERROR: " + e, file=sys.stderr)
sys.exit(1 if errors else 0)
' "$feature" $packages

# enabled <package...>: the packages whose feature a normal build of those packages turns on.
enabled() {
  local rc=0 tree p
  local selected=()
  for p in "$@"; do selected+=(-p "$p"); done
  tree=$("$cargo" tree --locked --manifest-path "$manifest" "${selected[@]}" \
    -e normal,build,features --target all --prefix none --format '{p} {f}' 2>&1) || rc=$?
  if ((rc != 0)) || [[ $tree != *"$1 v"* ]]; then
    echo "ERROR: cargo tree -e normal,build,features failed for $* (exit $rc):" >&2
    printf '%s\n' "$tree" >&2
    return 1
  fi
  # `store-schema v0.1.0 (/path) test-hooks`: the last field lists the resolved features, and a
  # node that is printed again ends with `(*)`. `store-schema feature "test-hooks"` is an edge.
  awk -v feature="$feature" '
    $2 ~ /^v[0-9]/ {
      last = ($NF == "(*)") ? NF - 1 : NF
      n = split($last, f, ",")
      for (i = 1; i <= n; i++) if (f[i] == feature) print $1
    }
    $2 == "feature" && $3 == "\"" feature "\"" { print $1 }
  ' <<<"$tree" | sort -u
}

# shellcheck disable=SC2086 # the package names are words
all=$(enabled $packages) || exit 1
if [[ -z $all ]]; then
  echo "no service build turns on a $feature feature ($packages)"
  exit 0
fi
named=0
for package in $packages; do
  on=$(enabled "$package") || exit 1
  for hooked in $on; do
    named=1
    echo "ERROR: a normal build of $package turns on $hooked/$feature; only dev-dependencies" \
      "and fuzz/ may enable it." >&2
    echo "--- what enables it (cargo tree -p $package -e normal,build,features -i $hooked)" >&2
    "$cargo" tree --locked --manifest-path "$manifest" -p "$package" -e normal,build,features \
      --target all -i "$hooked" >&2 || true
  done
done
if ((named == 0)); then
  # shellcheck disable=SC2086 # the names are words
  echo "ERROR: a normal build of the services turns on $feature of:" $all >&2
fi
exit 1

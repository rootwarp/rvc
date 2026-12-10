#!/usr/bin/env bash
# Tests for scripts/buf-breaking.sh.
# Each case builds a new git repository in a temp directory.
# The test does not read this clone. A shallow CI checkout can run it.
#   bash scripts/tests/buf-breaking-test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check=$here/../buf-breaking.sh

real_buf=$(command -v "${BUF:-buf}") || {
  echo "buf not found (${BUF:-buf}); install buf or set BUF" >&2
  exit 2
}
case "$real_buf" in
  /*) ;;
  *) real_buf=$PWD/$real_buf ;;
esac
export BUF=$real_buf

export GIT_AUTHOR_NAME=t
export GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t
export GIT_COMMITTER_EMAIL=t@example.invalid
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0
fail=0

# expect <name> <want-exit> <want-output-substring> -- <command...>
expect() {
  local name=$1 want_rc=$2 want_out=$3
  shift 4
  local out rc=0
  out=$("$@" 2>&1) || rc=$?
  if [[ $rc == "$want_rc" && $out == *"$want_out"* ]]; then
    pass=$((pass + 1))
    echo "ok   $name"
  else
    fail=$((fail + 1))
    echo "FAIL $name: exit $rc (want $want_rc), output:"
    printf '%s\n' "$out" | sed 's/^/     | /'
  fi
}

write_proto() {
  local dir=$1 field=$2
  mkdir -p "$dir/ethswarm/probe/v1" "$dir/.baseline"
  cat >"$dir/ethswarm/probe/v1/probe.proto" <<EOF
syntax = "proto3";

package ethswarm.probe.v1;

// Probe is a fixture message.
message Probe {
  int32 value = ${field};
}
EOF
}

write_buf_yaml() {
  cat >"$1/buf.yaml" <<'EOF'
version: v2
modules:
  - path: .
lint:
  use:
    - STANDARD
breaking:
  use:
    - FILE
EOF
}

build_baseline() {
  (cd "$1" && "$real_buf" build -o .baseline/v1.binpb)
}

init_repo() {
  local repo=$1
  mkdir -p "$repo"
  git -C "$repo" init -q -b base
}

commit_all() {
  git -C "$1" add -A
  git -C "$1" commit -q -m "$2"
}

# --baseline passes when the image matches the sources.
repo=$work/baseline_ok
init_repo "$repo"
write_proto "$repo/proto" 1
write_buf_yaml "$repo/proto"
build_baseline "$repo/proto"
expect "baseline in sync passes" 0 "buf breaking against .baseline/v1.binpb" -- \
  bash "$check" --baseline "$repo/proto"

# --baseline fails when a field number changes after the image is built.
repo=$work/baseline_break
init_repo "$repo"
write_proto "$repo/proto" 1
write_buf_yaml "$repo/proto"
build_baseline "$repo/proto"
write_proto "$repo/proto" 2
expect "baseline sees a deleted field" 100 "was deleted" -- \
  bash "$check" --baseline "$repo/proto"

expect "short ref is rejected" 1 "not a fully qualified ref" -- \
  bash "$check" develop "$repo/proto"

expect "missing ref is an error" 1 "does not resolve to a commit" -- \
  bash "$check" refs/heads/missing "$repo/proto"

expect "missing proto dir fails" 1 "not a directory" -- \
  bash "$check" --baseline "$work/does-not-exist"

expect "missing buf fails" 1 "buf not found" -- \
  env BUF="$work/no-such-buf" bash "$check" --baseline "$repo/proto"

# The same tree compared with its own commit is not a breaking change.
repo=$work/same_ref
init_repo "$repo"
write_proto "$repo/proto" 1
write_buf_yaml "$repo/proto"
build_baseline "$repo/proto"
commit_all "$repo" "base"
expect "same commit passes" 0 "buf breaking against refs/heads/base" -- \
  bash "$check" refs/heads/base "$repo/proto"

# Head deletes field 1. The baseline is rebuilt from head, so a fallback to the
# baseline would pass. The git compare must fail.
repo=$work/git_break
init_repo "$repo"
write_proto "$repo/proto" 1
write_buf_yaml "$repo/proto"
build_baseline "$repo/proto"
commit_all "$repo" "base"
git -C "$repo" checkout -q -b head
write_proto "$repo/proto" 2
build_baseline "$repo/proto"
commit_all "$repo" "break"
expect "field delete fails against the ref" 100 "buf breaking against refs/heads/base" -- \
  bash "$check" refs/heads/base "$repo/proto"

# The old commit has no buf.yaml. The script must use the baseline, and that compare passes.
repo=$work/fallback
init_repo "$repo"
write_proto "$repo/proto" 1
commit_all "$repo" "old"
git -C "$repo" checkout -q -b head
write_buf_yaml "$repo/proto"
build_baseline "$repo/proto"
commit_all "$repo" "add buf.yaml"
expect "missing buf.yaml uses the baseline" 0 "has no proto/buf.yaml" -- \
  bash "$check" refs/heads/base "$repo/proto"

# Same fallback, but the working tree no longer matches the baseline.
# A skip of the compare would pass. The compare must fail.
repo=$work/fallback_break
init_repo "$repo"
write_proto "$repo/proto" 1
commit_all "$repo" "old"
git -C "$repo" checkout -q -b head
write_buf_yaml "$repo/proto"
build_baseline "$repo/proto"
commit_all "$repo" "add buf.yaml"
write_proto "$repo/proto" 2
expect "fallback still rejects a deleted field" 100 "was deleted" -- \
  bash "$check" refs/heads/base "$repo/proto"

echo "$pass passed, $fail failed"
[[ $fail == 0 ]]

#!/usr/bin/env bash
# Classify changed paths for the CI area filter.
#
# A push runs every job. A pull request runs the validator-client jobs, the
# beacon-node jobs, or every job. A path outside those areas runs every job.
# A missing base, a shallow clone, or an empty diff also runs every job.
#
# Bash 4 or newer is required. macOS /bin/bash is 3.2. When Homebrew bash
# is installed, this script runs again with that binary.
# CI_AREA_BASH4 selects that binary. The default is Homebrew bash.
if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  reexec="${CI_AREA_BASH4:-/opt/homebrew/bin/bash}"
  if [ -x "$reexec" ]; then
    exec "$reexec" "$0" "$@"
  fi
  echo "ERROR: bash 4 or newer is required" >&2
  exit 1
fi
set -euo pipefail

event=${CI_EVENT_NAME:-}
base=${CI_BASE_SHA:-}
head=${CI_HEAD_SHA:-HEAD}
ref=${CI_REF:-}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --event|--base|--head|--ref)
      flag=$1
      if [ "$#" -lt 2 ]; then
        echo "ERROR: $flag needs a value" >&2
        exit 2
      fi
      case "$flag" in
        --event) event=$2 ;;
        --base) base=$2 ;;
        --head) head=$2 ;;
        --ref) ref=$2 ;;
      esac
      shift 2
      ;;
    *)
      echo "ERROR: unknown argument $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$head" ]; then
  head=HEAD
fi

run_vc=false
run_bn=false
run_all=false
reason=paths
count=0
list=
trap '[ -z "$list" ] || rm -f "$list"' EXIT

emit() {
  printf '%s=%s\n' "$1" "$2"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
  fi
}

finish() {
  if [ "$run_all" = true ]; then
    run_vc=true
    run_bn=true
  fi
  echo "area: ${reason}" >&2
  emit run_vc "$run_vc"
  emit run_bn "$run_bn"
  emit run_all "$run_all"
  emit vc_selected "$run_vc"
  emit bn_selected "$run_bn"
  exit 0
}

select_all() {
  run_all=true
  reason=$1
}

note_path() {
  local path=$1
  if [ -z "$path" ]; then
    return 0
  fi
  count=$((count + 1))
  case "$path" in
    crates/vc | crates/vc/* | bin | bin/*)
      run_vc=true
      ;;
    crates/bn | crates/bn/*)
      run_bn=true
      ;;
    crates/common | crates/common/* | crates/tools | crates/tools/* | \
      .cargo | .cargo/* | proto | proto/* | scripts | scripts/* | \
      .github | .github/* | deny.toml | Makefile | Cargo.* | .gitleaks*.toml)
      run_all=true
      ;;
    *)
      run_all=true
      ;;
  esac
}

read_status() {
  local status path
  while IFS= read -r -d '' status; do
    case "$status" in
      R* | C*)
        IFS= read -r -d '' path || true
        note_path "$path"
        IFS= read -r -d '' path || true
        note_path "$path"
        ;;
      *)
        IFS= read -r -d '' path || true
        note_path "$path"
        ;;
    esac
  done <"$list"
}

classify_diff() {
  local rc
  if [ -z "$base" ] || [ "$base" = "0000000000000000000000000000000000000000" ]; then
    select_all "missing base"
    return 0
  fi
  if ! git cat-file -e "${base}^{commit}" >/dev/null 2>&1; then
    select_all "base is not in this clone"
    return 0
  fi
  if ! git cat-file -e "${head}^{commit}" >/dev/null 2>&1; then
    select_all "head is not in this clone"
    return 0
  fi
  list=$(mktemp)
  set +e
  git diff --name-status --find-renames -z "${base}...${head}" >"$list" 2>/dev/null
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    select_all "git diff failed"
    return 0
  fi
  read_status
  if [ "$count" -eq 0 ]; then
    select_all "empty diff"
  fi
}

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  select_all "not a git checkout"
  finish
fi

case "$event" in
  push)
    select_all "push ${ref:-unknown}"
    ;;
  pull_request)
    classify_diff
    ;;
  *)
    select_all "event ${event:-empty}"
    ;;
esac
finish

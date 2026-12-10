#!/usr/bin/env bash
# Breaking-change gate for proto/ (buf FILE rules).
# Usage: buf-breaking.sh [GIT_REF | --baseline] [PROTO_DIR]
#   GIT_REF     compare against proto/ at that ref. Default: refs/heads/develop, else
#               refs/remotes/origin/develop. CI passes refs/remotes/origin/develop.
#               Only fully qualified refs (refs/...) are accepted, and each must exist under
#               exactly that name (git show-ref --verify). rev-parse would instead expand a
#               missing name through refs/tags/ (origin/develop -> refs/tags/origin/develop,
#               refs/heads/develop -> refs/tags/refs/heads/develop), so a pushed tag could
#               swap the baseline. A ref that does not exist is an error, never a skip.
#   --baseline  compare against the frozen proto/.baseline/v1.binpb instead.
#   PROTO_DIR   proto directory. Default: proto/ next to this script. Tests pass a fixture.
# When the comparison commit has no proto/buf.yaml, compare against .baseline/v1.binpb.
# develop has no proto/buf.yaml until this migration is on develop.
# Set BUF to use a specific buf binary (absolute, relative to the caller's cwd, or a name on PATH).
set -euo pipefail

if [[ $# -gt 2 ]]; then
  echo "usage: $0 [GIT_REF | --baseline] [PROTO_DIR]" >&2
  exit 2
fi

proto_dir=${2:-$(cd "$(dirname "$0")/../proto" && pwd -P)}
if [[ ! -d "$proto_dir" ]]; then
  echo "ERROR: $proto_dir is not a directory" >&2
  exit 1
fi
# pwd -P resolves /var -> /private/var. git rev-parse --show-toplevel does the same.
proto_dir=$(cd "$proto_dir" && pwd -P)

buf=${BUF:-buf}
buf_path=$(command -v "$buf" 2>/dev/null) || {
  echo "ERROR: buf not found ($buf); install buf or set BUF" >&2
  exit 1
}
case "$buf_path" in
  /*) ;;
  *) buf_path=$PWD/$buf_path ;;
esac
buf=$buf_path

cd -P "$proto_dir"

if [[ ${1:-} == --baseline ]]; then
  echo "buf breaking against .baseline/v1.binpb"
  exec "$buf" breaking --against .baseline/v1.binpb
fi

if [[ $# -gt 0 ]]; then
  if [[ $1 != refs/* ]]; then
    echo "ERROR: $1 is not a fully qualified ref (use e.g. refs/remotes/origin/develop)" >&2
    exit 1
  fi
  candidates=("$1")
else
  candidates=(refs/heads/develop refs/remotes/origin/develop)
fi
commit=""
ref=""
for ref in "${candidates[@]}"; do
  # show-ref --verify matches the exact refname only; then peel that object to a commit.
  if object=$(git show-ref --verify --hash "$ref" 2>/dev/null) \
    && commit=$(git rev-parse --verify -q --end-of-options "$object^{commit}"); then
    break
  fi
  commit=""
done
if [[ -z $commit ]]; then
  echo "ERROR: ${candidates[*]} does not resolve to a commit (fetch it first)" >&2
  exit 1
fi

repo_root=$(cd "$(git rev-parse --show-toplevel)" && pwd -P)
case "$PWD" in
  "$repo_root"/*) rel=${PWD#"$repo_root"/} ;;
  *)
    echo "ERROR: $PWD is outside $repo_root" >&2
    exit 1
    ;;
esac

# The first proto migration lands buf.yaml. Until develop has that file, git compare
# has no module config. Compare the committed image instead.
if ! git cat-file -e "${commit}:${rel}/buf.yaml" >/dev/null 2>&1; then
  echo "buf breaking against .baseline/v1.binpb ($ref has no ${rel}/buf.yaml)"
  exec "$buf" breaking --against .baseline/v1.binpb
fi

# The common dir also works from a linked worktree, whose .git is a file.
gitdir=$(git rev-parse --path-format=absolute --git-common-dir)
echo "buf breaking against $ref ($commit)"
exec "$buf" breaking --against "${gitdir}#ref=${commit},subdir=${rel}"

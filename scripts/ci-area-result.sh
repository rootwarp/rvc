#!/usr/bin/env bash
# Report one required CI check.
#
# Exit 0 when the changes job succeeded and the work job succeeded or was
# skipped. Exit 1 for every other result. A skipped work job still reports
# success, so the required check is present on every pull request.
#
# Usage: scripts/ci-area-result.sh <changes-result> <work-result>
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

changes=${1:-}
work=${2:-}

if [ "$changes" != "success" ]; then
  echo "changes job is ${changes:-missing}" >&2
  exit 1
fi

case "$work" in
  success | skipped)
    exit 0
    ;;
  *)
    echo "work job is ${work:-missing}" >&2
    exit 1
    ;;
esac

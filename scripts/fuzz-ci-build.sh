#!/usr/bin/env bash
# CI entry for fuzz/build-m2a.sh. ci.yml sets CARGO_PROFILE_DEV_DEBUG on every
# job. fuzz/m2a-common.sh rejects that name. Drop it here, then run the build.
# A local fuzz/build-m2a.sh still rejects the variable.
# Works on bash 3.2.
set -euo pipefail
unset CARGO_PROFILE_DEV_DEBUG
here=$(cd "$(dirname "$0")" && pwd)
exec bash "$here/../fuzz/build-m2a.sh"

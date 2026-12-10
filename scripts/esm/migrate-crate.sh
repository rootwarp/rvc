#!/usr/bin/env bash
# Copy one eth-swarm crate into crates/<group>/<crate>.
#
# Usage: migrate-crate.sh <crate> <group>
#
# Group is common, bn, vc, or tools.
# Stdout is one Migrated-From trailer. Put that line in the commit message.
# When refs/esm/eth-swarm is absent, this script fetches the pinned commit.

set -euo pipefail

# shellcheck source=scripts/esm/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <crate> <group>" >&2
  exit 2
fi

crate=$1
group=$2

case "$group" in
  common | bn | vc | tools) ;;
  *)
    echo "Group must be common, bn, vc, or tools." >&2
    exit 2
    ;;
esac

if [[ ! "$crate" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "Crate name is not safe: ${crate}." >&2
  exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root" || exit 1

pin=""
if ! pin=$(esm_resolve_source); then
  exit 1
fi

src="crates/${crate}"
if ! git cat-file -e "${pin}:${src}" 2>/dev/null; then
  echo "Source path ${src} is not in ${pin}." >&2
  exit 1
fi

dest="crates/${group}/${crate}"
if [[ -e "$dest" ]]; then
  echo "Destination ${dest} already exists." >&2
  exit 1
fi

mkdir -p "crates/${group}"
# COPYFILE_DISABLE stops macOS tar from adding AppleDouble files.
COPYFILE_DISABLE=1 git archive --format=tar "$pin" "$src" |
  COPYFILE_DISABLE=1 tar -x --strip-components=1 -C "crates/${group}"

printf 'Migrated-From: rootwarp/eth-swarm@%s %s\n' "${pin:0:7}" "$src"

#!/usr/bin/env bash
# Print the manifest of a release: the commit, the toolchain, the builder image
# and the sha256 of each file in DIR. The same commit and files give the same bytes.
# The pins come from the commit at HEAD, not from the working tree.
# Usage: release-manifest.sh [--repo REPO] DIR
# Exit: 0 written, 1 a pin or a file is refused, 2 usage.
# Works on bash 3.2.
set -euo pipefail
# With CDPATH, cd can go to another directory and print its path.
unset CDPATH

usage() {
  echo "usage: release-manifest.sh [--repo REPO] DIR" >&2
  exit 2
}

refuse() {
  echo "ERROR: $*" >&2
  exit 1
}

repo=$(cd "$(dirname "$0")/.." && pwd)
if [[ ${1:-} == --repo ]]; then
  [[ $# -ge 2 ]] || usage
  repo=$2
  shift 2
fi
[[ $# -eq 1 && -d ${1:-} ]] || usage
dir=$1

commit=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
toolchain=$(git -C "$repo" show "$commit:rust-toolchain.toml" \
  | sed -n 's/^channel = "\([0-9.]*\)"$/\1/p')
image=$(git -C "$repo" show "$commit:Dockerfile" \
  | sed -n 's/^FROM \([^ ]*@sha256:[0-9a-f]\{64\}\) AS chef$/\1/p')
[[ $toolchain =~ ^[0-9.]+$ ]] || refuse "rust-toolchain.toml of $commit pins no channel"
[[ $image =~ ^[^[:space:]]+$ ]] || refuse "the chef stage of $commit has no image digest"

export LC_ALL=C
other=$(find "$dir/." -mindepth 1 ! -type f)
[[ -z $other ]] || refuse "not a regular file: $other"
odd=$(find "$dir/." -mindepth 1 -name '*[!A-Za-z0-9._-]*')
[[ -z $odd ]] || refuse "a file name has a character other than A-Z a-z 0-9 . _ -: $odd"
# sha256sum and shasum read stdin for the name "-", also after "--".
dash=$(find "$dir/." -mindepth 1 -name '-*')
[[ -z $dash ]] || refuse "a file name starts with -: $dash"
names=$(cd "$dir" && find . -type f | sed 's|^\./||' | sort)
[[ -n $names ]] || refuse "no files in $dir"

sha256=(sha256sum)
command -v sha256sum > /dev/null 2>&1 || sha256=(shasum -a 256)
hashes=$(cd "$dir" && printf '%s\n' "$names" | xargs "${sha256[@]}" --)

cat << MANIFEST
rvc release manifest v1
commit: $commit
toolchain: $toolchain
builder-image: $image
$hashes
MANIFEST

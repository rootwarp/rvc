#!/usr/bin/env bash
# Verify the signature of a release manifest, then the files in DIR against it.
# The key is release/allowed_signers of the commit at HEAD, so check out the
# release tag first. The signature is FILE.sig. release/README.md has the steps.
#
# After the signature, the manifest must have the exact bytes that
# release-manifest.sh writes for this commit and DIR. Thus a changed, missing or
# extra file, another commit and another pin all fail, and nothing parses the manifest.
#
# ssh-keygen reads the first signature block of FILE.sig and accepts all bytes
# after it. FILE.sig must be that block and nothing else.
#
# Usage: verify-release-manifest.sh [--repo REPO] --manifest FILE DIR
# Env: RELEASE_MANIFEST is FILE when --manifest is not given.
# Exit: 0 verified, 1 refused, 2 usage, 3 ssh-keygen is missing.
# Works on bash 3.2.
set -euo pipefail
# With CDPATH, cd can go to another directory and print its path.
unset CDPATH
# The grep of macOS reads its options from GREP_OPTIONS too, and then a good
# signature block can fail the check below.
unset GREP_OPTIONS

usage() {
  echo "usage: verify-release-manifest.sh [--repo REPO] --manifest FILE DIR" >&2
  exit 2
}

refuse() {
  echo "ERROR: $*" >&2
  echo "The steps are in release/README.md." >&2
  exit 1
}

here=$(cd "$(dirname "$0")" && pwd)
repo=$here/..
manifest=${RELEASE_MANIFEST:-}
while [[ $# -gt 1 ]]; do
  case $1 in
    --repo) repo=$2 ;;
    --manifest) manifest=$2 ;;
    *) usage ;;
  esac
  shift 2
done
[[ $# -eq 1 && -d ${1:-} && -n $manifest ]] || usage
dir=$1
if ! command -v ssh-keygen > /dev/null 2>&1; then
  echo "ERROR: ssh-keygen is not installed" >&2
  exit 3
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

commit=$(git -C "$repo" rev-parse --verify 'HEAD^{commit}')
git -C "$repo" show "$commit:release/allowed_signers" > "$tmp/signers" 2> /dev/null || true
[[ -s $tmp/signers ]] || refuse "commit $commit has no release key (release/allowed_signers)"
[[ -f $manifest ]] || refuse "no manifest at $manifest"
[[ -f $manifest.sig ]] || refuse "no signature at $manifest.sig"

# The signature and the comparison read the same copy.
cat -- "$manifest" > "$tmp/signed"
cat -- "$manifest.sig" > "$tmp/sig"
if ! ssh-keygen -Y verify -f "$tmp/signers" -I release -n rvc-release-manifest \
  -s "$tmp/sig" < "$tmp/signed" >&2; then
  refuse "the signature is not valid for $manifest and the release key of $commit"
fi

# Write the block again from its base64 lines. Each other byte makes a difference.
{
  echo "-----BEGIN SSH SIGNATURE-----"
  sed '1d;$d' "$tmp/sig" | LC_ALL=C grep -x '[A-Za-z0-9+/=][A-Za-z0-9+/=]*' || true
  echo "-----END SSH SIGNATURE-----"
} > "$tmp/block"
if ! cmp -s "$tmp/sig" "$tmp/block"; then
  refuse "$manifest.sig has bytes that are not part of one signature block"
fi

bash "$here/release-manifest.sh" --repo "$repo" "$dir" > "$tmp/built"
if ! diff -u "$tmp/signed" "$tmp/built" >&2; then
  refuse "the files in $dir or the commit $commit differ from the signed manifest (- signed, + found)"
fi
echo "verified: the release key signed $manifest, and the files in $dir match it"

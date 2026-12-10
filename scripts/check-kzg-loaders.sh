#!/usr/bin/env bash
# Fail if any crate can reach a trusted-setup load path other than crypto-kzg's pinned JSON loader,
# or if blst is built with `portable` anywhere in the workspace.
#   1. Nothing under crates/ or bin/ names c-kzg's embedded settings (`ethereum_kzg_settings`, which
#      escape the digest pin), its text-format file loader (`load_trusted_setup_file`), or its raw
#      loader (`KzgSettings::load_trusted_setup`). The one allowed raw-loader call is in
#      crates/bn/crypto-kzg/src/setup.rs, behind the digest check. The other two names are forbidden
#      there too.
#   2. `cargo tree -e features -i blst` (all targets, all features) shows no `portable`.
# Usage: scripts/check-kzg-loaders.sh [repo-root]
# Env: CARGO (default `cargo`); KZG_CHECK_NO_RG=1 forces the grep fallback. Works on bash 3.2.
set -euo pipefail
root=${1:-"$(cd "$(dirname "$0")/.." && pwd)"}
cd "$root"
cargo=${CARGO:-cargo}
pattern='ethereum_kzg_settings|load_trusted_setup_file|KzgSettings::load_trusted_setup'
always_forbidden='ethereum_kzg_settings|load_trusted_setup_file'
allowed_file=crates/bn/crypto-kzg/src/setup.rs
dir=crates/bn/crypto-kzg/
fail=0

if [[ ! -d $dir ]]; then
  echo "ERROR: $dir not found under $root"
  exit 1
fi

# 1. Forbidden loaders under crates/ and bin/. Hidden and ignored files are searched too, so rg
#    and grep agree. A raw-loader line in the allowed file is dropped unless it also names one of
#    the always-forbidden loaders.
hits=""
rc=1
search_error=0
for tree in crates bin; do
  [[ -d $tree ]] || continue
  part=""
  part_rc=0
  if [[ -z ${KZG_CHECK_NO_RG:-} ]] && command -v rg >/dev/null 2>&1; then
    part=$(rg -n --hidden --no-ignore -e "$pattern" "${tree}/") || part_rc=$?
  else
    part=$(grep -rnE -e "$pattern" "${tree}/") || part_rc=$?
  fi
  case $part_rc in
    0)
      if [[ -n $hits ]]; then
        hits=$(printf '%s\n%s' "$hits" "$part")
      else
        hits=$part
      fi
      rc=0
      ;;
    1) ;;
    *)
      echo "ERROR: searching ${tree}/ failed (exit $part_rc)"
      search_error=1
      ;;
  esac
done
if ((search_error == 0 && rc == 0)); then
  # shellcheck disable=SC2016 # $0 is an awk field, not a shell expansion
  hits=$(printf '%s\n' "$hits" | awk -v f="$allowed_file:" -v bad="$always_forbidden" \
    'index($0, f) != 1 || $0 ~ bad') || true
  [[ -n $hits ]] || rc=1
fi
if ((search_error != 0)); then
  fail=1
elif ((rc == 0)); then
  echo "ERROR: forbidden c-kzg setup loader under crates/ or bin/:"
  printf '%s\n' "$hits"
  fail=1
elif ((rc != 1)); then
  echo "ERROR: searching crates/ and bin/ failed (exit $rc)"
  fail=1
fi

# 2. No `portable` blst. A failed or empty tree is not a pass: the check would prove nothing.
rc=0
tree=$("$cargo" tree -e features -i blst --target all --all-features --locked 2>&1) || rc=$?
if ((rc != 0)) || [[ $tree != *blst* ]]; then
  echo "ERROR: cargo tree -e features -i blst failed (exit $rc):"
  printf '%s\n' "$tree"
  fail=1
# Match the feature edge, not the word. `grep -w portable` also matches cargo's
# download progress for `portable-atomic`, which is not blst's `portable` feature.
elif grep -F 'feature "portable"' <<<"$tree"; then
  echo "ERROR: blst is built with portable:"
  printf '%s\n' "$tree"
  fail=1
fi

if ((fail == 0)); then
  echo "kzg loaders OK"
fi
exit "$fail"

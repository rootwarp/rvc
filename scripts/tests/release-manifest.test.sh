#!/usr/bin/env bash
# Tests for scripts/release-manifest.sh and scripts/verify-release-manifest.sh.
# Each run makes its own keys with ssh-keygen and removes them. Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
write="$here/../release-manifest.sh"
verify="$here/../verify-release-manifest.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

passed=0
failed=0

report() {
  if [[ $1 -eq 0 ]]; then
    passed=$((passed + 1))
    echo "ok   - $2"
  else
    failed=$((failed + 1))
    echo "FAIL - $2"
    printf '%s\n' "${3:-}" | sed 's/^/       /'
  fi
}

# run_check EXIT TEXT DESCRIPTION COMMAND...: the exit code, and TEXT in the output.
run_check() {
  local expect=$1 text=$2 desc=$3 rc=0 out ok=0
  shift 3
  out=$("$@" 2>&1) || rc=$?
  [[ $rc -eq $expect && $out == *"$text"* ]] || ok=1
  report "$ok" "$desc" "exit $rc, want $expect with \"$text\": $out"
}

repo=$tmp/repo
files=$tmp/files
digest=$(printf 'a%.0s' $(seq 64))
image=example/cargo-chef:latest-rust-1.2.3@sha256:$digest

commit_all() {
  git -C "$repo" add -A
  git -C "$repo" -c user.name=test -c user.email=test@example.invalid \
    -c commit.gpgsign=false commit --quiet --allow-empty -m test
}

make_key() {
  ssh-keygen -q -t ed25519 -N '' -C '' -f "$tmp/$1"
}

publish_key() {
  mkdir -p "$repo/release"
  printf 'release namespaces="rvc-release-manifest" %s\n' "$(cat "$tmp/$1.pub")" \
    > "$repo/release/allowed_signers"
}

# sign KEY NAMESPACE FILE: write FILE.sig.
sign() {
  rm -f "$3.sig"
  ssh-keygen -q -Y sign -f "$tmp/$1" -n "$2" "$3" 2> /dev/null
}

git init --quiet "$repo"
printf 'FROM %s AS chef\nFROM chef AS builder\n' "$image" > "$repo/Dockerfile"
printf '[toolchain]\nchannel = "1.2.3"\n' > "$repo/rust-toolchain.toml"
commit_all
mkdir "$files"
printf 'verify\n' > "$files/cl-verify"
printf 'node\n' > "$files/cl-node"

# ---- the writer ----

manifest=$tmp/v1.0.0.txt
bash "$write" --repo "$repo" "$files" > "$manifest" || true
# openssl is a second implementation of sha256.
{
  echo "rvc release manifest v1"
  echo "commit: $(git -C "$repo" rev-parse HEAD)"
  echo "toolchain: 1.2.3"
  echo "builder-image: $image"
  for name in cl-node cl-verify; do
    echo "$(openssl dgst -sha256 -r "$files/$name" | cut -d' ' -f1)  $name"
  done
} > "$tmp/want"
report "$(cmp -s "$tmp/want" "$manifest" && echo 0 || echo 1)" \
  "the manifest has the commit, the toolchain, the image and each sha256" "$(cat "$manifest")"

mkdir "$tmp/again"
cp "$files/cl-verify" "$tmp/again/cl-verify"
cp "$files/cl-node" "$tmp/again/cl-node"
touch -t 200001010000 "$tmp/again/cl-node"
printf 'FROM other AS chef\n' > "$repo/Dockerfile"
bash "$write" --repo "$repo" "$tmp/again" > "$tmp/again.txt" || true
git -C "$repo" checkout --quiet -- Dockerfile
report "$(cmp -s "$manifest" "$tmp/again.txt" && [[ -s $manifest ]] && echo 0 || echo 1)" \
  "the same commit and files give the same bytes" "$(cat "$tmp/again.txt")"

mkdir "$tmp/empty" "$tmp/link" "$tmp/nested" "$tmp/nested/sub" "$tmp/name"
ln -s "$files/cl-node" "$tmp/link/cl-node"
printf 'x\n' > "$tmp/nested/sub/cl-node"
printf 'x\n' > "$tmp/name/two words"
run_check 1 "no files" "no files" bash "$write" --repo "$repo" "$tmp/empty"
run_check 1 "not a regular file" "a symlink" bash "$write" --repo "$repo" "$tmp/link"
run_check 1 "not a regular file" "a directory" bash "$write" --repo "$repo" "$tmp/nested"
run_check 1 "file name" "a file name with a space" bash "$write" --repo "$repo" "$tmp/name"
run_check 2 "usage" "the writer without a directory" bash "$write" --repo "$repo"

# sha256sum and shasum read stdin for the name "-", also after "--".
for name in - -n --help; do
  rm -rf "$tmp/dash"
  mkdir "$tmp/dash"
  printf 'x\n' > "$tmp/dash/$name"
  run_check 1 "starts with -" "a file with the name $name" bash "$write" --repo "$repo" "$tmp/dash"
done

# CDPATH has a directory with the same relative name and other files.
mkdir -p "$tmp/cdpath/files"
printf 'other\n' > "$tmp/cdpath/files/cl-node"
(cd "$tmp" && CDPATH=$tmp/cdpath bash "$write" --repo "$repo" files) > "$tmp/cdpath.txt" 2>&1 || true
report "$(cmp -s "$manifest" "$tmp/cdpath.txt" && [[ -s $manifest ]] && echo 0 || echo 1)" \
  "CDPATH does not change the directory of the writer" "$(cat "$tmp/cdpath.txt")"

# ---- the verifier ----

check() {
  bash "$verify" --repo "$repo" --manifest "$manifest" "$@"
}

# The commit of the manifest must be the commit with the key.
refresh() {
  commit_all
  bash "$write" --repo "$repo" "$files" > "$manifest"
  sign release rvc-release-manifest "$manifest"
}

make_key release
make_key other

refresh
run_check 1 "has no release key" "no key in the commit" check "$files"
publish_key release
run_check 1 "has no release key" "a key that is not in the commit" check "$files"
: > "$repo/release/allowed_signers"
refresh
run_check 1 "has no release key" "an empty key file" check "$files"

publish_key release
refresh
run_check 0 "verified" "a signed manifest and its files" check "$files"

run_check 0 "verified" "a manifest from the environment" \
  env RELEASE_MANIFEST="$manifest" bash "$verify" --repo "$repo" "$files"

# A relative script path and a relative DIR, with the same names below CDPATH.
scripts=$(cd "$here/.." && pwd)
mkdir -p "$tmp/cdpath/$(basename "$scripts")"
# shellcheck disable=SC2016 # the inner bash expands its own arguments
run_check 0 "verified" "CDPATH does not change the directories of the verifier" \
  env CDPATH="$tmp/cdpath" bash -c 'cd "$1" && bash "$2/verify-release-manifest.sh" --repo "$3" --manifest "$4" "$5"' \
  _ "$(dirname "$scripts")" "$(basename "$scripts")" "$repo" "$manifest" "$files"

# The grep of macOS reads GREP_OPTIONS: -v gives it no line of a good block.
run_check 0 "verified" "GREP_OPTIONS=-v and the grep of this host" env GREP_OPTIONS=-v \
  bash "$verify" --repo "$repo" --manifest "$manifest" "$files"
# GNU grep 3.6 and later ignores the variable. This grep fails when the variable reaches it.
mkdir "$tmp/bin"
cat > "$tmp/bin/grep" << STUB
#!/bin/sh
if [ -n "\${GREP_OPTIONS+set}" ]; then
  echo "grep: GREP_OPTIONS reached grep" >&2
  exit 2
fi
exec "$(command -v grep)" "\$@"
STUB
chmod +x "$tmp/bin/grep"
run_check 0 "verified" "GREP_OPTIONS does not reach grep" env PATH="$tmp/bin:$PATH" GREP_OPTIONS=--color=always \
  bash "$verify" --repo "$repo" --manifest "$manifest" "$files"

mv "$manifest.sig" "$tmp/kept.sig"
run_check 1 "no signature" "no signature" check "$files"
: > "$manifest.sig"
run_check 1 "signature is not valid" "an empty signature" check "$files"
sign other rvc-release-manifest "$manifest"
run_check 1 "signature is not valid" "another key" check "$files"
sign release git "$manifest"
run_check 1 "signature is not valid" "a signature for another use" check "$files"
cp "$tmp/kept.sig" "$manifest.sig"

# ssh-keygen reads the first signature block and accepts each of these files.
# more TEXT DESCRIPTION: the file is refused with TEXT.
more() {
  run_check 1 "$1" "a signature file with $2" check "$files"
  cp "$tmp/kept.sig" "$manifest.sig"
}
block="one signature block"
sign other rvc-release-manifest "$manifest"
cp "$manifest.sig" "$tmp/other.sig"
cat "$tmp/kept.sig" "$tmp/other.sig" > "$manifest.sig"
more "$block" "a second signature block"
{
  cat "$tmp/kept.sig"
  echo "a line"
} > "$manifest.sig"
more "$block" "a line after the block"
{
  cat "$tmp/kept.sig"
  echo
} > "$manifest.sig"
more "$block" "an empty line after the block"
{
  cat "$tmp/kept.sig"
  printf 'x'
} > "$manifest.sig"
more "$block" "a byte without a newline after the block"
{
  cat "$tmp/kept.sig"
  printf '\0\n'
} > "$manifest.sig"
more "$block" "a NUL byte after the block"
{
  printf '%s' "$(cat "$tmp/kept.sig")"
  printf ' more\n'
} > "$manifest.sig"
more "$block" "text on the last line"
sed '$d' "$tmp/kept.sig" > "$manifest.sig"
printf -- '-----END SSH SIGNATURE-----\0\n' >> "$manifest.sig"
more "$block" "a NUL byte on the last line"
# The command substitution drops the newline at the end. ssh-keygen accepts the file.
printf '%s' "$(cat "$tmp/kept.sig")" > "$manifest.sig"
more "$block" "no newline at the end"
sed "s/\$/$(printf '\r')/" "$tmp/kept.sig" > "$manifest.sig"
# An ssh-keygen that refuses this file gives the other message.
more "ERROR: " "a carriage return on each line"
run_check 0 "verified" "the signature block alone, after those files" check "$files"

cp "$manifest" "$tmp/kept.txt"
sed 's/^toolchain: .*/toolchain: 9.9.9/' "$tmp/kept.txt" > "$manifest"
run_check 1 "signature is not valid" "a changed manifest" check "$files"
rm "$manifest"
run_check 1 "no manifest" "no manifest" check "$files"
cp "$tmp/kept.txt" "$manifest"

cp -R "$files" "$tmp/changed"
printf 'x\n' >> "$tmp/changed/cl-node"
run_check 1 "cl-node" "a changed file" check "$tmp/changed"
cp -R "$files" "$tmp/missing"
rm "$tmp/missing/cl-node"
run_check 1 "cl-node" "a missing file" check "$tmp/missing"
cp -R "$files" "$tmp/extra"
printf 'x\n' > "$tmp/extra/.hidden"
run_check 1 ".hidden" "an extra file" check "$tmp/extra"
run_check 1 "no files" "no files with a valid signature" check "$tmp/empty"

commit_all
run_check 1 "commit: " "a signed manifest of another commit" check "$files"
run_check 2 "usage" "the verifier without a manifest" bash "$verify" --repo "$repo" "$files"

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]

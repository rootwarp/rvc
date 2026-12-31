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

mv "$manifest.sig" "$tmp/kept.sig"
run_check 1 "no signature" "no signature" check "$files"
: > "$manifest.sig"
run_check 1 "signature is not valid" "an empty signature" check "$files"
sign other rvc-release-manifest "$manifest"
run_check 1 "signature is not valid" "another key" check "$files"
sign release git "$manifest"
run_check 1 "signature is not valid" "a signature for another use" check "$files"
cp "$tmp/kept.sig" "$manifest.sig"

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

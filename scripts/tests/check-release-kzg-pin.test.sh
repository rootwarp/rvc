#!/usr/bin/env bash
# Tests for scripts/check-release-kzg-pin.sh with stub binaries. Works on bash 3.2.
# crates/bn/cl-verify/tests/release_kzg_pin.rs runs the script on the real cl-verify.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-release-kzg-pin.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0
failed=0

# The stub knows if its setup is the vendored one, and then runs GOOD or BAD.
stub() {
  local good=$1 bad=$2
  cat > "$tmp/stub" << STUB
#!/usr/bin/env bash
while [[ \$1 != --trusted-setup ]]; do shift; done
want=\$(openssl dgst -sha256 -r '$here/../../crates/bn/crypto-kzg/data/trusted_setup_4096.json' | cut -d' ' -f1)
got=\$(openssl dgst -sha256 -r "\$2" | cut -d' ' -f1)
serve() {
  trap 'exit 0' TERM
  echo 'cl-verify ready' >&2
  while :; do sleep 0.1; done
}
refuse() {
  echo "trusted setup sha256 mismatch: expected \$want, got \$got" >&2
  exit "\$1"
}
if [[ \$got == "\$want" ]]; then $good; else $bad; fi
STUB
}

run_check() {
  local expect=$1 text=$2 desc=$3 rc=0 out
  out=$(START_TIMEOUT_SECS=${LIMIT:-60} bash "$script" "$tmp/stub" 2>&1) || rc=$?
  if [[ $rc -eq $expect && $out == *"$text"* ]]; then
    passed=$((passed + 1))
    echo "ok   - $desc"
  else
    failed=$((failed + 1))
    echo "FAIL - $desc (exit $rc, want $expect with \"$text\")"
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

stub serve 'refuse 1'
run_check 0 "refuses" "a binary with the digest check"
stub serve serve
run_check 1 "changed trusted setup" "a binary that starts with each setup"
stub 'refuse 1' 'refuse 1'
run_check 1 "pinned trusted setup" "a binary that refuses each setup"
stub serve 'refuse 0'
run_check 1 "changed trusted setup" "a refusal with exit 0"
stub serve 'echo "trusted setup JSON: bad" >&2; exit 1'
run_check 1 "changed trusted setup" "a failure without the digest error"
stub serve 'want=0; refuse 1'
run_check 1 "changed trusted setup" "a refusal that names another digest"
# Both starts hang, so a slow host cannot change which one reaches the limit.
stub 'exec sleep 30' 'exec sleep 30'
LIMIT=1 run_check 1 "got timeout" "a binary that never gets ready"

rc=0
bash "$script" "$tmp/absent" > /dev/null 2>&1 || rc=$?
if [[ $rc -eq 2 ]]; then
  passed=$((passed + 1))
  echo "ok   - no binary is a usage error"
else
  failed=$((failed + 1))
  echo "FAIL - no binary is a usage error (exit $rc)"
fi

echo "$passed passed, $failed failed"
[[ $failed -eq 0 ]]

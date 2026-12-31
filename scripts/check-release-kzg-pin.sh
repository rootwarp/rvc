#!/usr/bin/env bash
# Start a cl-verify binary with a trusted setup that has one changed byte, and
# then with the pinned setup. The first start must exit 1 with the digest error.
# The second start must get ready and stop with exit 0 on SIGTERM.
# release.yml gives it the release binary of the double build.
#
# Env: START_TIMEOUT_SECS, the longest wait for one start (default 60).
# Usage: check-release-kzg-pin.sh BINARY
# Exit: 0 the binary refuses the changed setup only, 1 it does not, 2 usage.
# Works on bash 3.2.
set -euo pipefail

if [[ $# -ne 1 || ! -f ${1:-} ]]; then
  echo "usage: check-release-kzg-pin.sh BINARY" >&2
  exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
setup=$root/crates/bn/crypto-kzg/data/trusted_setup_4096.json
limit=${START_TIMEOUT_SECS:-60}

# cl-verify refuses a socket path with a symlink and a network file that the group can write.
umask 022
tmp=$(cd "$(mktemp -d)" && pwd -P)
log=$tmp/log
child=
cleanup() {
  if [[ -n $child ]]; then
    kill -KILL "$child" 2> /dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() {
  echo "ERROR: $*" >&2
  sed 's/^/  /' "$log" >&2
  exit 1
}

file_sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum -- "$1" | cut -d' ' -f1
  else
    shasum -a 256 -- "$1" | cut -d' ' -f1
  fi
}

# An artifact download drops the execute bit.
cp -- "$1" "$tmp/cl-verify"
chmod 755 "$tmp/cl-verify"

# The shape of the Kurtosis devnet, as in crates/bn/ipc/src/testkit/devnet.rs. cl-verify
# reads the network before the setup, and only the first 40 bytes of the genesis state.
mkdir "$tmp/net"
cat > "$tmp/net/config.yaml" << 'YAML'
PRESET_BASE: 'minimal'
CONFIG_NAME: 'testnet'
GENESIS_FORK_VERSION: 0x10000038
ELECTRA_FORK_VERSION: 0x60000038
ELECTRA_FORK_EPOCH: 0
FULU_FORK_VERSION: 0x70000038
FULU_FORK_EPOCH: 0
GLOAS_FORK_VERSION: 0x80000038
GLOAS_FORK_EPOCH: 0
SLOT_DURATION_MS: 6000
MAX_PAYLOAD_SIZE: 10485760
MAX_BLOBS_PER_BLOCK_ELECTRA: 9
BLOB_SCHEDULE:
  - EPOCH: 0
    MAX_BLOBS_PER_BLOCK: 21
YAML
printf '%040d' 0 > "$tmp/net/genesis.ssz"

# Change the first hex digit of the first point: the file stays valid JSON.
head=$(head -c 200 "$setup")
before=${head%%0x*}
offset=$((${#before} + 2))
digit=a
if [[ ${head:$offset:1} == a ]]; then
  digit=b
fi
cp -- "$setup" "$tmp/changed.json"
chmod 644 "$tmp/changed.json"
printf '%s' "$digit" | dd of="$tmp/changed.json" bs=1 seek="$offset" conv=notrunc 2> /dev/null
changed_bytes=$(cmp -l "$setup" "$tmp/changed.json" | wc -l || true)
: > "$log"
[[ $changed_bytes -eq 1 ]] || fail "the changed setup differs in $changed_bytes bytes, not 1"

# Start the binary with the setup $1. outcome is `ready`, `exit <status>` or `timeout`.
start() {
  local status=0 deadline=$((SECONDS + limit))
  : > "$log"
  env -u NOTIFY_SOCKET "$tmp/cl-verify" \
    --trusted-setup "$1" \
    --socket "$tmp/run/cl-verify/cl-verify.sock" \
    --peer-uid "$(id -u)" \
    --pubkey-snapshot "$tmp/pubkeys.bin" \
    --network-dir "$tmp/net" \
    --metrics-port 0 > /dev/null 2> "$log" &
  child=$!
  outcome='timeout'
  while kill -0 "$child" 2> /dev/null; do
    if grep -q 'cl-verify ready' "$log"; then
      outcome=ready
      return
    fi
    if [[ $SECONDS -ge $deadline ]]; then
      return
    fi
    sleep 0.1
  done
  wait "$child" || status=$?
  child=
  outcome="exit $status"
}

mkdir "$tmp/run"
pinned=$(file_sha256 "$setup")
changed=$(file_sha256 "$tmp/changed.json")

start "$tmp/changed.json"
[[ $outcome == "exit 1" ]] || fail "changed trusted setup: want exit 1, got $outcome"
grep -qF "trusted setup sha256 mismatch: expected $pinned, got $changed" "$log" \
  || fail "changed trusted setup: no digest error for $changed"

start "$setup"
[[ $outcome == ready ]] || fail "pinned trusted setup: want ready, got $outcome"
status=0
kill -TERM "$child"
wait "$child" || status=$?
child=
[[ $status -eq 0 ]] || fail "pinned trusted setup: exit $status after SIGTERM"

echo "cl-verify refuses the trusted setup $changed and starts with $pinned"

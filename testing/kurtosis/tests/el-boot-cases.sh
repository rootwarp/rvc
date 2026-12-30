# shellcheck shell=bash
# EL bootnode cases of issue 2047, shared by the run-node, memload, chaos and
# range-sync suites. Source it after ok and bad are defined.
#
# el_boot_cases SCRIPT runs the block of SCRIPT that finds the EL bootnodes and
# starts the dedicated Geth. kurtosis, curl and docker are stubs that log.

el_boot_stubs() {
  local dir=$1
  mkdir -p "$dir"
  cat >"$dir/kurtosis" <<'STUB'
#!/bin/bash
echo "WARN: a newer Kurtosis CLI is available" >&2
[[ "$1 $2 $5" == "port print rpc" && -f $CASE/port.$4 ]] || exit 1
cat "$CASE/port.$4"
STUB
  # A URL without a scheme fails, so a bare host:port cannot pass by luck.
  cat >"$dir/curl" <<'STUB'
#!/bin/bash
url=${!#}
echo "$url" >>"$CASE/curl.log"
[[ $url == http://* && -f $CASE/enode.${url##*:} ]] || exit 7
printf '{"jsonrpc":"2.0","id":1,"result":{"enode":"%s"}}\n' "$(cat "$CASE/enode.${url##*:}")"
STUB
  cat >"$dir/docker" <<'STUB'
#!/bin/bash
echo "$*" >>"$CASE/docker.log"
case $1 in
  ps)
    [[ "$*" == *"network=kt-el-boot"* ]] || exit 1
    cat "$CASE/names" 2>/dev/null || true
    ;;
  inspect)
    [[ "$*" == *'"kt-el-boot"'* ]] || exit 1
    for arg in "$@"; do
      if [[ -f $CASE/ip.$arg ]]; then cat "$CASE/ip.$arg"; exit 0; fi
    done
    exit 1
    ;;
esac
STUB
  chmod +x "$dir/kurtosis" "$dir/curl" "$dir/docker"
}

# el_boot_run SCRIPT CASE_DIR: sets el_rc, el_out and el_run (the docker run line).
el_boot_run() {
  local script=$1 case_dir=$2
  {
    printf 'set -euo pipefail\nhere=%q\n' "$(cd "$(dirname "$script")" && pwd)"
    printf 'ENCLAVE=el-boot GETH_IMAGE=geth LH_IMAGE=lh EL_NAME=node-mode-el EL_PORT=1\n'
    printf 'genesis=/genesis jwt_dir=/jwt\n'
    grep -E '^(\.|source) .*el_boot\.sh' "$script" || true
    awk '/^el_boot=/ {keep=1} keep {print} keep && /--bootnodes=/ {exit}' "$script"
  } >"$case_dir/block.sh"
  el_rc=0
  el_out=$(CASE="$case_dir" PATH="$el_boot_tmp/stubs:$PATH" bash "$case_dir/block.sh" 2>&1) || el_rc=$?
  el_run=$(grep '^run ' "$case_dir/docker.log" 2>/dev/null || true)
}

el_boot_want() {
  local name=$1 script=$2 case_dir=$3 bootnodes=$4
  el_boot_run "$script" "$case_dir"
  if [[ $el_rc -eq 0 && " $el_run " == *" --bootnodes=$bootnodes "* ]]; then ok "$name"
  else bad "$name" "exit $el_rc"$'\n'"$el_out"$'\n'"docker: $el_run"; fi
}

el_boot_refuse() {
  local name=$1 script=$2 case_dir=$3
  el_boot_run "$script" "$case_dir"
  if [[ $el_rc -ne 0 && -z $el_run ]] && grep -Fq 'no EL bootnode' <<<"$el_out"; then ok "$name"
  else bad "$name" "exit $el_rc"$'\n'"$el_out"$'\n'"docker: $el_run"; fi
}

el_boot_cases() {
  local script=$1 dir
  local lh=el-1-geth-lighthouse ls=el-2-geth-lodestar
  el_boot_tmp=$(mktemp -d)
  el_boot_stubs "$el_boot_tmp/stubs"

  dir="$el_boot_tmp/bare"; mkdir "$dir"
  echo '127.0.0.1:32769' >"$dir/port.$lh"
  echo '127.0.0.1:32770' >"$dir/port.$ls"
  echo 'enode://aa@172.16.0.11:30303' >"$dir/enode.32769"
  echo 'enode://bb@172.16.0.12:30303?discport=0' >"$dir/enode.32770"
  el_boot_want "a bare host:port rpc answer gives the EL its bootnodes" "$script" "$dir" \
    'enode://aa@172.16.0.11:30303,enode://bb@172.16.0.12:30303?discport=0'
  if [[ $(head -n 1 "$dir/curl.log" 2>/dev/null) == http://127.0.0.1:32769 ]]; then
    ok "a bare host:port is queried as http://host:port"
  else
    bad "a bare host:port is queried as http://host:port" "$(cat "$dir/curl.log" 2>/dev/null)"
  fi

  dir="$el_boot_tmp/url"; mkdir "$dir"
  echo 'http://127.0.0.1:32769' >"$dir/port.$lh"
  echo 'enode://aa@172.16.0.11:30303' >"$dir/enode.32769"
  el_boot_want "an http:// rpc answer still works, and one EL is sufficient" "$script" "$dir" \
    'enode://aa@172.16.0.11:30303'

  dir="$el_boot_tmp/noise"; mkdir "$dir"
  printf 'INFO[2026-12-30T10:00:00Z] engine is up: 1\n\n  127.0.0.1:32769 \r\n' >"$dir/port.$lh"
  echo 'enode://aa@172.16.0.11:30303' >"$dir/enode.32769"
  el_boot_want "log lines and whitespace around the rpc answer are ignored" "$script" "$dir" \
    'enode://aa@172.16.0.11:30303'

  dir="$el_boot_tmp/loopback"; mkdir "$dir"
  echo '127.0.0.1:32769' >"$dir/port.$lh"
  echo '127.0.0.1:32770' >"$dir/port.$ls"
  echo 'enode://aa@127.0.0.1:30303' >"$dir/enode.32769"
  echo 'enode://bb@0.0.0.0:30303?discport=0' >"$dir/enode.32770"
  printf '%s\n' "cl-1-lighthouse-geth--1" "$lh--2" "$ls--3" >"$dir/names"
  echo 172.16.0.11 >"$dir/ip.$lh--2"
  echo 172.16.0.12 >"$dir/ip.$ls--3"
  el_boot_want "a loopback or wildcard enode host becomes the container IP" "$script" "$dir" \
    'enode://aa@172.16.0.11:30303,enode://bb@172.16.0.12:30303?discport=0'

  dir="$el_boot_tmp/no-ip"; mkdir "$dir"
  echo '127.0.0.1:32769' >"$dir/port.$lh"
  echo 'enode://aa@127.0.0.1:30303' >"$dir/enode.32769"
  el_boot_refuse "a loopback enode without a container IP does not start the EL" "$script" "$dir"

  dir="$el_boot_tmp/none"; mkdir "$dir"
  el_boot_refuse "no rpc port on either EL does not start a peerless EL" "$script" "$dir"

  dir="$el_boot_tmp/no-enode"; mkdir "$dir"
  echo '127.0.0.1:32769' >"$dir/port.$lh"
  echo '127.0.0.1:32770' >"$dir/port.$ls"
  el_boot_refuse "no enode from either EL does not start a peerless EL" "$script" "$dir"

  rm -rf "$el_boot_tmp"
}

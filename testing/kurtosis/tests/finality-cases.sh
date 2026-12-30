# shellcheck shell=bash
# Finalized checkpoint cases of issue 2056, shared by the run-node, chaos,
# memload and range-sync suites. Source it after ok and bad are defined.
#
# finality_cases SCRIPT runs the checkpoint reader of SCRIPT against stub
# reference CLs. states/head has the current finalized checkpoint, epoch 4.
# states/finalized has the one from two epochs before, whose state the CLs
# have already pruned.

finality_stubs() {
  local dir=$1
  mkdir -p "$dir"
  cat >"$dir/answer" <<'STUB'
#!/bin/bash
echo "$1" >>"$FINALITY_LOG"
case $1 in
  */eth/v1/beacon/states/head/finality_checkpoints) epoch=4 root=$HEAD_ROOT ;;
  */eth/v1/beacon/states/finalized/finality_checkpoints) epoch=2 root=0x$(printf '22%.0s' {1..32}) ;;
  *) exit 22 ;;
esac
printf '{"data":{"finalized":{"epoch":"%s","root":"%s"}}}\n' "$epoch" "$root"
STUB
  # shellcheck disable=SC2016 # the stub expands its own last argument
  printf '#!/bin/bash\nexec "%s/answer" "${!#}"\n' "$dir" >"$dir/curl"
  chmod +x "$dir"/*
}

# finality_reader SCRIPT DIR writes DIR/read.sh, which prints the checkpoint
# that SCRIPT reads. range-sync.sh has an inline Python reader; the others have
# finalized_of.
finality_reader() {
  local script=$1 dir=$2
  if grep -q '^finalized_of()' "$script"; then
    {
      printf 'set -euo pipefail\n'
      awk '/^finalized_of\(\)/ {keep=1} keep {print} keep && /^}/ {exit}' "$script"
      printf 'finalized_of http://127.0.0.1:4000\n'
    } >"$dir/read.sh"
    return
  fi
  cat >"$dir/reader.py" <<'PY'
import io, subprocess, sys, urllib.request
answer = sys.argv[1]
def urlopen(url, timeout=None):
    return io.BytesIO(subprocess.run([answer, url], check=True, stdout=subprocess.PIPE).stdout)
urllib.request.urlopen = urlopen
sys.argv = ["-", "http://127.0.0.1:4000", "http://127.0.0.1:4001"]
PY
  awk '/^checkpoint=\$\(python3 - / {keep=1; next} keep && /^PY$/ {exit} keep {print}' \
    "$script" >>"$dir/reader.py"
  printf 'python3 "%s/reader.py" "%s/stubs/answer"\n' "$dir" "$dir" >"$dir/read.sh"
}

finality_cases() {
  local script=$1 dir out rc=0 root zero name
  root="0x$(printf '44%.0s' {1..32})"
  zero="0x$(printf '00%.0s' {1..32})"
  dir=$(mktemp -d)
  finality_stubs "$dir/stubs"
  finality_reader "$script" "$dir"

  name="the checkpoint is the current one, from states/head/finality_checkpoints"
  : >"$dir/log"
  out=$(FINALITY_LOG="$dir/log" HEAD_ROOT="$root" PATH="$dir/stubs:$PATH" bash "$dir/read.sh" 2>&1) || rc=$?
  if [[ $rc -eq 0 && ($out == "4 $root" || $out == "$root:4") ]] \
    && ! grep -Fq 'states/finalized/' "$dir/log"; then ok "$name"
  else bad "$name" "exit $rc"$'\n'"$out"$'\n'"$(cat "$dir/log")"; fi

  name="a zero finalized root is refused"
  rc=0
  out=$(FINALITY_LOG="$dir/log" HEAD_ROOT="$zero" PATH="$dir/stubs:$PATH" bash "$dir/read.sh" 2>&1) || rc=$?
  if [[ $rc -ne 0 ]] && grep -Fq 'finalized root is zero' <<<"$out"; then ok "$name"
  else bad "$name" "exit $rc"$'\n'"$out"; fi
  rm -rf "$dir"
}

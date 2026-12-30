# shellcheck shell=bash
# Service account case of issue 2049, shared by the run-node, chaos, memload,
# range-sync, exit7, exit8 and exit9 suites. Source it after ok and bad are
# defined.
#
# service_user_cases SCRIPT runs ensure_users of SCRIPT. PATH holds only stubs,
# so no account is created on the host. The useradd stub fails as Ubuntu 26.04
# does for a login user: exit 16.

service_user_stubs() {
  local dir=$1
  mkdir -p "$dir"
  cat >"$dir/useradd" <<'STUB'
#!/bin/bash
echo "$*" >>"$USERADD_LOG"
[[ " $* " == *" --system "* ]] && exit 0
echo "useradd: Can't get unique subordinate UID range" >&2
exit 16
STUB
  # No account and no group exists yet.
  printf '#!/bin/bash\nexit 1\n' >"$dir/id"
  printf '#!/bin/bash\nexit 2\n' >"$dir/getent"
  printf '#!/bin/bash\nexit 0\n' >"$dir/groupadd"
  printf '#!/bin/bash\nexit 0\n' >"$dir/usermod"
  chmod +x "$dir"/*
}

service_user_cases() {
  local script=$1 dir out rc=0 user want=''
  local name="ensure_users creates the eight ethswarm-* accounts with useradd --system"
  dir=$(mktemp -d)
  service_user_stubs "$dir/stubs"
  {
    printf 'set -euo pipefail\n'
    awk '/^ensure_users\(\)/ {keep=1} keep {print} keep && /^}/ {exit}' "$script"
    printf 'ensure_users\n'
  } >"$dir/block.sh"
  : >"$dir/useradd.log"
  out=$(USERADD_LOG="$dir/useradd.log" PATH="$dir/stubs" /bin/bash "$dir/block.sh" 2>&1) || rc=$?
  for user in verify engine chain store discv5 p2p sync api; do
    want+="--system --no-create-home --user-group --shell /usr/sbin/nologin ethswarm-$user"$'\n'
  done
  if [[ $rc -eq 0 && "$(cat "$dir/useradd.log")"$'\n' == "$want" ]]; then ok "$name"
  else bad "$name" "exit $rc"$'\n'"$out"$'\n'"useradd: $(cat "$dir/useradd.log")"; fi
  rm -rf "$dir"
}

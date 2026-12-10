#!/usr/bin/env bash
# Resolve the frozen eth-swarm commit for the migration scripts.
# This file is sourced. It is not a command.
#
# Use refs/esm/eth-swarm when that ref points at the pin.
# When the ref is absent, fetch the full pin from GitHub.
# Git cannot fetch the 7-character form of the pin.
# ESM_ETH_SWARM_SHA, ESM_ETH_SWARM_REMOTE, and ESM_ETH_SWARM_FETCH_REF
# override the pin, the remote, and the fetch ref. Tests set them.

esm_resolve_source() {
  local pin remote fetch_ref have
  pin=${ESM_ETH_SWARM_SHA:-a0b8f2571410cac670fd2057ac356a7f05b3a688}
  remote=${ESM_ETH_SWARM_REMOTE:-https://github.com/rootwarp/eth-swarm}
  fetch_ref=${ESM_ETH_SWARM_FETCH_REF:-a0b8f2571410cac670fd2057ac356a7f05b3a688}
  if have=$(git rev-parse --verify --quiet 'refs/esm/eth-swarm^{commit}'); then
    if [[ "$have" != "$pin" ]]; then
      echo "refs/esm/eth-swarm points at ${have}, not ${pin}." >&2
      return 1
    fi
  else
    git fetch "$remote" "$fetch_ref"
    have=$(git rev-parse --verify --quiet 'FETCH_HEAD^{commit}') || return 1
    if [[ "$have" != "$pin" ]]; then
      echo "The fetch of ${remote} ${fetch_ref} returned ${have}, not ${pin}." >&2
      return 1
    fi
    git update-ref refs/esm/eth-swarm "$have"
  fi
  printf '%s\n' "$pin"
}

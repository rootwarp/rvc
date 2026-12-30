# shellcheck shell=bash
# Bootnodes for the dedicated Geth that a harness adds to an enclave (issue
# 2047). An EL without a peer answers SYNCING to every newPayload.

# el_rpc_url ENCLAVE SERVICE: the http:// URL of the EL JSON-RPC port.
# ethereum-package sets no application protocol on this port, so Kurtosis prints
# a bare host:port. Lines that are not one address are log lines.
el_rpc_url() {
  kurtosis port print "$1" "$2" rpc | tr -d '\r' | awk '
    {gsub(/^[ \t]+|[ \t]+$/, "")}
    !url && /^(http:\/\/)?([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]+\/?$/ {url = $0}
    END {
      if (!url) exit 1
      sub(/^http:\/\//, "", url)
      print "http://" url
    }'
}

# el_container_ip ENCLAVE SERVICE: the IP of the container on the enclave network.
# A second enclave can have a service of the same name, hence the network filter.
el_container_ip() {
  local name
  name=$(docker ps --filter "network=kt-$1" --format '{{.Names}}' \
    | awk -v p="$2--" '!name && index($0, p) == 1 {name = $0} END {print name}')
  [[ -n $name ]] || return 1
  docker inspect "$name" --format "{{(index .NetworkSettings.Networks \"kt-$1\").IPAddress}}"
}

# el_enode ENCLAVE SERVICE: the enode of the EL, with a host that a container on
# the enclave network can dial.
el_enode() {
  local url body enode ip
  url=$(el_rpc_url "$1" "$2") || { echo "$2: no rpc address from kurtosis port print" >&2; return 1; }
  body=$(curl -sf --max-time 10 -X POST -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"admin_nodeInfo","params":[]}' "$url") \
    || { echo "$2: admin_nodeInfo failed at $url" >&2; return 1; }
  enode=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["enode"])' \
    <<<"$body" 2>/dev/null) || enode=
  if [[ $enode != enode://*@*:* ]]; then
    echo "$2: admin_nodeInfo at $url returned no enode" >&2
    return 1
  fi
  case ${enode#*@} in
    127.* | 0.0.0.0:* | localhost:* | '[::1]:'* | '[::]:'*)
      ip=$(el_container_ip "$1" "$2") || ip=
      if [[ -z $ip ]]; then
        echo "$2: $enode is not dialable and the container has no IP on kt-$1" >&2
        return 1
      fi
      # The port follows the last colon: a ?discport= suffix has no colon.
      enode="${enode%%@*}@$ip:${enode##*:}"
      ;;
  esac
  printf '%s\n' "$enode"
}

# el_bootnodes ENCLAVE SERVICE...: the --bootnodes value. It fails when no
# service gives an enode. One enode is sufficient.
el_bootnodes() {
  local enclave=$1 svc enode list=
  shift
  for svc in "$@"; do
    enode=$(el_enode "$enclave" "$svc") || continue
    list="${list:+$list,}$enode"
  done
  if [[ -z $list ]]; then
    echo "no EL bootnode in enclave $enclave (asked: $*). The dedicated EL is not started without a peer." >&2
    return 1
  fi
  printf '%s\n' "$list"
}

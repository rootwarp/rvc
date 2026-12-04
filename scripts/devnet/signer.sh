#!/usr/bin/env bash
# Start the rvc-signer processes that hold the keys of rvc. attach-rvc.sh runs
# this stage when SIGNER is basic (one signer) or dvt (three nodes, threshold 2).

set -euo pipefail

# devnet.env sets CHAIN_ID again: keep the value of the process env.
_KEEP_CHAIN_ID="${CHAIN_ID-1337}"
# shellcheck disable=SC1091
source "$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd -P)/lib/common.sh"
CHAIN_ID="$_KEEP_CHAIN_ID"

SIGNER_BIN="${SIGNER_BIN:-${SCRIPT_DIR}/../../target/release/rvc-signer}"
DVT_THRESHOLD=2

# The CA, the client certificate of rvc and one certificate for each node.
make_certs() {
    local name san
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 30 -subj "/CN=devnet-ca" -keyout ca.key -out ca.pem
    for name in rvc "$@"; do
        san="DNS:${name}"
        [[ "$name" == rvc ]] || san="${san},IP:127.0.0.1"
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -subj "/CN=${name}" -keyout "${name}.key" -out "${name}.csr"
        printf 'subjectAltName=%s\n' "$san" >"${name}.ext"
        openssl x509 -req -in "${name}.csr" -CA ca.pem -CAkey ca.key \
            -CAcreateserial -days 30 -extfile "${name}.ext" -out "${name}.pem"
    done
    rm -f -- ca.key
}

# One share of each key for each node, in the layout that rvc-signer loads.
split_keys_for_nodes() {
    local keystore i
    for keystore in "${SIGNER_DIR}"/keys/keystore-*.json; do
        rm -rf -- "${SIGNER_DIR}/split"
        "$SIGNER_BIN" split-key --keystore "$keystore" \
            --password-file "${SIGNER_DIR}/password.txt" \
            --output-password-file "${SIGNER_DIR}/password.txt" \
            --threshold "$DVT_THRESHOLD" --shares "$1" --output-dir "${SIGNER_DIR}/split"
        for ((i = 1; i <= $1; i++)); do
            mv -- "${SIGNER_DIR}/split/share-${i}/keystore.json" \
                "${SIGNER_DIR}/node-${i}/keys/$(basename -- "$keystore")"
            mv -- "${SIGNER_DIR}/split/share-${i}/share-meta.json" "${SIGNER_DIR}/node-${i}/keys/"
        done
    done
    rm -rf -- "${SIGNER_DIR}/split"
}

render_node() {
    local i="$1" nodes="$2" dir="${SIGNER_DIR}/node-$1" j peers=""
    {
        printf '[signer]\n'
        printf 'listen_address = "127.0.0.1:%s"\n' "$((SIGNER_GRPC_PORT + i - 1))"
        printf 'keystore_dir = "%s"\n' "${dir}/keys"
        printf 'password_file = "%s"\n' "${SIGNER_DIR}/password.txt"
        printf 'backend = "%s"\n' "$SIGNER"
        printf 'tls_cert = "%s"\n' "${SIGNER_DIR}/tls/signer-${i}.pem"
        printf 'tls_key = "%s"\n' "${SIGNER_DIR}/tls/signer-${i}.key"
        printf 'tls_ca_cert = "%s"\n' "${SIGNER_DIR}/tls/ca.pem"
        if [[ "$SIGNER" == dvt ]]; then
            for ((j = 1; j <= nodes; j++)); do
                [[ "$j" -eq "$i" ]] || peers="${peers}${peers:+, }\"127.0.0.1:$((SIGNER_GRPC_PORT + j - 1))\""
            done
            printf '\n[signer.dvt]\npeers = [%s]\nthreshold = %s\nindex = %s\n' \
                "$peers" "$DVT_THRESHOLD" "$i"
        fi
        if [[ "$PROFILE" == gloas ]]; then
            bn_spec_json | gloas_config_toml
        fi
    } >"${dir}/config.toml"
}

start_node() {
    local i="$1" dir="${SIGNER_DIR}/node-$1" pid n
    local grpc=$((SIGNER_GRPC_PORT + $1 - 1)) metrics=$((SIGNER_METRICS_PORT + $1 - 1))
    set -- serve --config "${dir}/config.toml" --data-dir "${dir}/state" \
        --init-slashing-db --metrics-address "127.0.0.1:${metrics}"
    if [[ "$SIGNER" == dvt ]]; then
        set -- "$@" --dvt-allowed-peers "${SIGNER_DIR}/peers.toml"
    fi
    inventory_append pid "signer-${i}" "${dir}/signer.pid"
    RUST_LOG=info "$SIGNER_BIN" "$@" >>"${dir}/signer.log" 2>&1 &
    pid=$!
    printf '%s\n' "$pid" >"${dir}/signer.pid"
    disown
    # rvc-signer opens the gRPC port last, after the keys and the slashing DB.
    for ((n = 0; n < 60; n++)); do
        _pid_live "$pid" || break
        if _pid_owns_port "$pid" "$metrics" && _pid_owns_port "$pid" "$grpc"; then
            return 0
        fi
        sleep 0.5
    done
    die_notready "rvc-signer node ${i} did not start; see ${dir}/signer.log"
}

main() {
    local nodes=1 i path
    parse_common_flags "$@"
    SIGNER_DIR="${DATA_DIR}/signer"
    require_chain_1337
    require_signer_mode
    [[ "$SIGNER" != off ]] || die_usage "SIGNER=off starts no signer (expected basic|dvt)"
    unset MNEMONIC || true
    [[ "$SIGNER" != dvt ]] || nodes=3
    require_cmd openssl
    [[ -x "$SIGNER_BIN" ]] ||
        die_usage "no ${SIGNER_BIN}; run cargo build --release -p rvc-signer-bin --features dvt"
    validate_data_exists "passwords.txt" "${KEYS_DIR}/rvc/passwords.txt" "02-keys.sh"
    for path in "$DATA_DIR" "$SIGNER_DIR" "${SIGNER_DIR}"/node-* "${SIGNER_DIR}"/node-*/state; do
        if [[ -L "$path" ]]; then
            die_usage "refusing symlink: ${path}"
        fi
    done

    umask 077
    stop_signers
    trap _stop_signers_on_failure EXIT
    inventory_append datadir signer "$SIGNER_DIR"
    # Only the slashing databases in node-*/state stay.
    rm -rf -- "${SIGNER_DIR}"/{tls,keys,split,password.txt,peers.toml,tls.log,split.log} \
        "${SIGNER_DIR}"/node-*/{keys,config.toml,signer.log}
    mkdir -p -- "${SIGNER_DIR}/tls" "${SIGNER_DIR}/keys"
    for ((i = 1; i <= nodes; i++)); do
        mkdir -p -- "${SIGNER_DIR}/node-${i}/keys" "${SIGNER_DIR}/node-${i}/state"
    done
    chmod 700 "$SIGNER_DIR" "${SIGNER_DIR}"/node-* "${SIGNER_DIR}"/node-*/state

    log_info "signer: ${SIGNER}, ${nodes} node(s)"
    (cd "${SIGNER_DIR}/tls" && make_certs $(seq -f 'signer-%g' 1 "$nodes")) \
        >"${SIGNER_DIR}/tls.log" 2>&1 || die_infra "openssl failed; see ${SIGNER_DIR}/tls.log"
    openssl rand -hex 16 >"${SIGNER_DIR}/password.txt"
    python3 "${SCRIPT_DIR}/../devnet_signer_keys.py" --keys-dir "${KEYS_DIR}/rvc" \
        --password-file "${SIGNER_DIR}/password.txt" --out-dir "${SIGNER_DIR}/keys" ||
        die_infra "cannot re-encrypt the keystores of rvc"
    if [[ "$SIGNER" == dvt ]]; then
        split_keys_for_nodes "$nodes" >"${SIGNER_DIR}/split.log" 2>&1 ||
            die_infra "split-key failed; see ${SIGNER_DIR}/split.log"
        for ((i = 1; i <= nodes; i++)); do
            printf '[[peer]]\npeer_cn = "signer-%s"\nshare_index = %s\naddr = "127.0.0.1:%s"\n' \
                "$i" "$i" "$((SIGNER_GRPC_PORT + i - 1))"
        done >"${SIGNER_DIR}/peers.toml"
    else
        mv -- "${SIGNER_DIR}"/keys/*.json "${SIGNER_DIR}/node-1/keys/"
    fi
    # After the split, no file may hold a complete key.
    rm -rf -- "${SIGNER_DIR}/keys"
    for ((i = 1; i <= nodes; i++)); do
        render_node "$i" "$nodes"
        start_node "$i"
    done
    log_success "signer ready"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi

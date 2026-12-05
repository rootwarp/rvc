#!/usr/bin/env bash
# Chain + client report: validator_perf.py, devnet_report.py, verdict.json.

set -euo pipefail

_REPORT_DIR="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd -P)"
# shellcheck disable=SC1091
source "${_REPORT_DIR}/lib/common.sh"

STRICT="${STRICT:-0}"
FAIL_UNDER_ARGS=()
ANNOTATIONS=()
PERF_MAPPED_EXIT=0
CHAIN_THRESHOLDS="pass"
# Empty unless rvc ran with a scheduled Gloas fork.
GLOAS_FORK=""
S5A_PRESENCE="pass"
S5B_LIVENESS="pass"
S7_BLOCKED="pass"
MISSING_FAMILIES=""
MISSING_LIVENESS=""

# Scrape/PRD family names, not Rust declaration sites.
_K_ROWS=(
    "K1 rvc_orchestrator_slots_processed_total"
    "K2 rvc_orchestrator_missed_slots_total"
    "K3 rvc_orchestrator_slot_processing_duration_seconds"
    "K4 rvc_attestations_total"
    "K5 rvc_aggregations_total"
    "K6 rvc_proposals_total"
    "K7 rvc_signing_duration_seconds"
    "K8 rvc_slashing_protection_checks_total"
    "K9 rvc_slashing_reserve_tx_hold_duration_ms"
    "K10 rvc_slot_phase_offset_ms"
    "K11 rvc_duties_fetched_total"
    "K11 rvc_duty_reorg_detected_total"
    "K12 rvc_bn_health_tier"
    "K12 rvc_proposer_bn_latency_ms"
    "K13 rvc_tasks_running"
    "K13 rvc_task_exits_total"
    "K13 rvc_sse_events_dropped_total"
)

# 5.2 owns bn_url() in common.sh; keep a local fallback so 5.3 stays out of it.
if ! declare -F bn_url >/dev/null 2>&1; then
    bn_url() {
        local port="${CL_HTTP_PORT:-}"
        if [[ -z "$port" ]]; then
            die_usage "CL_HTTP_PORT is not set"
        fi
        case "$port" in
            *[!0-9]*)
                die_usage "CL_HTTP_PORT must be a port number"
                ;;
        esac
        printf 'http://127.0.0.1:%s\n' "$port"
    }
fi

parse_report_flags() {
    local -a rest
    rest=()
    STRICT=0
    DRY_RUN=0
    FAIL_UNDER_ARGS=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --strict)
                STRICT=1
                shift
                ;;
            --fail-under)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == --* ]]; then
                    die_usage "--fail-under requires METRIC=VALUE"
                fi
                FAIL_UNDER_ARGS+=("$2")
                shift 2
                ;;
            --fail-under=*)
                if [[ -z "${1#--fail-under=}" ]]; then
                    die_usage "--fail-under requires METRIC=VALUE"
                fi
                FAIL_UNDER_ARGS+=("${1#--fail-under=}")
                shift
                ;;
            *)
                rest+=("$1")
                shift
                ;;
        esac
    done
    export STRICT DRY_RUN
    if [[ ${#rest[@]} -eq 0 ]]; then
        parse_common_flags
    else
        parse_common_flags "${rest[@]}"
    fi
}

_split_fail_under() {
    local blob="${1:-}"
    local item
    while [[ -n "$blob" ]]; do
        item="${blob%%,*}"
        blob="${blob#"$item"}"
        blob="${blob#,}"
        if [[ -n "$item" ]]; then
            FAIL_UNDER_ARGS+=("$item")
        fi
    done
}

_apply_fail_under_from_env() {
    if [[ ${#FAIL_UNDER_ARGS[@]} -gt 0 ]]; then
        return 0
    fi
    _split_fail_under "${FAIL_UNDER:-}"
}

_apply_fail_under_from_run_json() {
    local path="${RUN_DIR}/run.json"
    local raw
    if [[ ${#FAIL_UNDER_ARGS[@]} -gt 0 ]]; then
        return 0
    fi
    # Explicit --profile owns FAIL_UNDER; do not mix in a previous run's value.
    if [[ -n "${PROFILE:-}" ]]; then
        return 0
    fi
    if [[ ! -f "$path" || -L "$path" ]]; then
        return 0
    fi
    raw="$(jq -r '.fail_under // empty' "$path" 2>/dev/null || true)"
    _split_fail_under "$raw"
}

# Decimal-normalize a digit string via $((10#…)) so leading zeros are not
# octal (08 / 032). Reject empty/non-digits; optional min/max bounds.
_parse_uint() {
    local name="$1"
    local raw="${2:-}"
    local min="${3:-}"
    local max="${4:-}"
    local n
    case "$raw" in
        '' | *[!0-9]*)
            die_usage "${name} must be a non-negative integer (got ${raw:-<empty>})"
            ;;
    esac
    # More than 18 digits can overflow the arithmetic and land in the limits.
    n="${raw#"${raw%%[!0]*}"}"
    if [[ ${#n} -gt 18 ]]; then
        die_usage "${name} is too large (got ${raw})"
    fi
    n=$((10#$raw))
    if [[ -n "$min" ]] && ((n < min)); then
        die_usage "${name} must be >= ${min} (got ${raw})"
    fi
    if [[ -n "$max" ]] && ((n > max)); then
        die_usage "${name} must be <= ${max} (got ${raw})"
    fi
    printf '%s' "$n"
}

# Soft ceilings: keep arithmetic and BN math in a sane range.
_MAX_SLOTS_PER_EPOCH=65536
_MAX_EPOCHS=1000000
_MAX_SLOT=1000000000
_MAX_HEAD_EPOCH=1000000000

_epochs_from_run_json() {
    local path="${RUN_DIR}/run.json"
    local epochs
    epochs="$(jq -r '.epochs // empty' "$path" 2>/dev/null || true)"
    _parse_uint "run.json epochs" "$epochs" 1 "$_MAX_EPOCHS"
}

# Head epoch for the report window. DEVNET_HEAD_EPOCH skips the BN (tests).
_load_head_epoch() {
    local override="${DEVNET_HEAD_EPOCH:-}"
    local raw spe
    if [[ -n "$override" ]]; then
        _HEAD_EPOCH="$(_parse_uint "DEVNET_HEAD_EPOCH" "$override" 0 "$_MAX_HEAD_EPOCH")"
        return 0
    fi
    raw="$(
        bn_get /eth/v1/beacon/headers/head \
            | jq -r '.data.header.message.slot // empty' \
            | tr -d '[:space:]'
    )" || die_infra "failed to read BN head slot"
    raw="$(_parse_uint "BN head slot" "$raw" 0 "$_MAX_SLOT")" \
        || die_infra "the beacon node gave no valid head slot"
    spe="${SLOTS_PER_EPOCH:-32}"
    spe="$(_parse_uint "SLOTS_PER_EPOCH" "$spe" 1 "$_MAX_SLOTS_PER_EPOCH")"
    _HEAD_EPOCH=$((raw / spe))
}

# validator_perf --epochs N --allow-unfinalized uses to=head-2 and
# from=to-N+1. --epochs 28 at head_epoch 28 is from=-1. Clamp into the
# elapsed safe range 0..head-2. Head < 2 cannot be satisfied.
_clamp_epoch_window() {
    local requested head_epoch max_safe from_epoch
    requested="$(_parse_uint "epoch window count" "${1:-}" 1 "$_MAX_EPOCHS")"
    head_epoch="$(_parse_uint "head epoch" "${2:-}" 0 "$_MAX_HEAD_EPOCH")"
    if ((head_epoch < 2)); then
        die_usage "epoch window cannot be satisfied: requested ${requested} epochs but head_epoch=${head_epoch} has no safe epoch (head_epoch must be at least 2)"
    fi
    max_safe=$((head_epoch - 2))
    from_epoch=$((max_safe - requested + 1))
    _WINDOW_TO="$max_safe"
    if ((from_epoch < 0)); then
        log_warn "requested ${requested} epochs exceeds elapsed safe epochs 0-${max_safe} (head_epoch=${head_epoch}); clamping start to 0"
        _WINDOW_FROM=0
        _WINDOW_CLAMPED=1
    else
        _WINDOW_FROM="$from_epoch"
        _WINDOW_CLAMPED=0
    fi
}

# stdin → DEST. O_NOFOLLOW + O_EXCL random tmp; empty allowed. 2 = symlink.
_atomic_replace_stdin() {
    local dest="${1:-}"
    if [[ -z "$dest" ]]; then
        return 1
    fi
    python3 -c '
import os, sys

dest = sys.argv[1]
data = sys.stdin.buffer.read()
directory = os.path.dirname(os.path.abspath(dest))
if os.path.islink(directory):
    sys.exit(2)
if not os.path.isdir(directory):
    sys.exit(1)
if os.path.lexists(dest) and os.path.islink(dest):
    sys.exit(2)

tmp = dest + ".tmp." + os.urandom(16).hex()
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
fd = -1
try:
    fd = os.open(tmp, flags, 0o600)
    if data:
        os.write(fd, data)
    os.fchmod(fd, 0o600)
    os.close(fd)
    fd = -1
    if os.path.islink(tmp) or os.path.islink(dest):
        os.unlink(tmp)
        sys.exit(2)
    os.replace(tmp, dest)
    tmp = ""
except OSError:
    sys.exit(1)
finally:
    if fd >= 0:
        os.close(fd)
    if tmp:
        try:
            os.unlink(tmp)
        except OSError:
            pass
' "$dest"
}

# rvc.json pubkey set → bare-hex rvc-pubkeys.txt (A3-10 strip). 2=symlink, 3=empty/invalid.
_write_rvc_pubkeys_from_json() {
    local src="${1:-}"
    local dest="${2:-}"
    python3 -c '
import json, os, sys

src, dest = sys.argv[1], sys.argv[2]
directory = os.path.dirname(os.path.abspath(dest))
if os.path.islink(src) or os.path.islink(os.path.dirname(os.path.abspath(src))):
    sys.exit(2)
if os.path.islink(directory):
    sys.exit(2)
if not os.path.isdir(directory):
    sys.exit(1)
if os.path.lexists(dest) and os.path.islink(dest):
    sys.exit(2)

try:
    with open(src, encoding="utf-8") as fh:
        doc = json.load(fh)
except (OSError, json.JSONDecodeError):
    sys.exit(1)

keys = doc.get("pubkeys") if isinstance(doc, dict) else None
if not isinstance(keys, list) or not keys:
    sys.exit(3)

lines = []
for raw in keys:
    if not isinstance(raw, str):
        sys.exit(3)
    item = raw.strip()
    if item.lower().startswith("0x"):
        item = item[2:]
    item = item.lower()
    if len(item) != 96 or any(c not in "0123456789abcdef" for c in item):
        sys.exit(3)
    lines.append(item)
data = ("\n".join(lines) + "\n").encode("ascii")

tmp = dest + ".tmp." + os.urandom(16).hex()
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
fd = -1
try:
    fd = os.open(tmp, flags, 0o600)
    os.write(fd, data)
    os.fchmod(fd, 0o600)
    os.close(fd)
    fd = -1
    if os.path.islink(tmp) or os.path.islink(dest):
        os.unlink(tmp)
        sys.exit(2)
    os.replace(tmp, dest)
    tmp = ""
except OSError:
    sys.exit(1)
finally:
    if fd >= 0:
        os.close(fd)
    if tmp:
        try:
            os.unlink(tmp)
        except OSError:
            pass
' "$src" "$dest"
}

write_rvc_pubkeys() {
    local dest="${RUN_DIR}/rvc-pubkeys.txt"
    local rvc_json="${RUN_DIR}/rvc.json"
    local rc=0

    _write_rvc_pubkeys_from_json "$rvc_json" "$dest" || rc=$?
    if [[ "$rc" -eq 2 ]]; then
        die_usage "refusing symlink rvc-pubkeys.txt: ${dest}"
    fi
    if [[ "$rc" -eq 3 ]]; then
        die_usage "rvc.json pubkey set is empty (produced by attach-rvc.sh)"
    fi
    if [[ "$rc" -ne 0 ]]; then
        die_infra "failed to write ${dest}"
    fi
    chmod 600 "$dest" || die_infra "failed to chmod ${dest}"
}

translate_perf_exit() {
    local rc="${1:-0}"
    case "$rc" in
        0)
            CHAIN_THRESHOLDS="pass"
            return 0
            ;;
        4)
            CHAIN_THRESHOLDS="fail"
            PERF_MAPPED_EXIT=4
            return 0
            ;;
        3)
            ANNOTATIONS+=("degraded")
            CHAIN_THRESHOLDS="pass"
            if [[ "$STRICT" == "1" ]]; then
                PERF_MAPPED_EXIT=3
            else
                log_warn "validator_perf.py degraded; annotating degraded"
            fi
            return 0
            ;;
        *)
            die_infra "validator_perf.py failed (exit ${rc})"
            ;;
    esac
}

run_chain_report() {
    local out="${RUN_DIR}/chain.json"
    local epochs child_rc=0 write_rc=0 item
    local duties_dir="${RUN_DIR}/proposer_duties"
    local -a cmd _pipe

    epochs="$(_epochs_from_run_json)"
    _load_head_epoch
    _clamp_epoch_window "$epochs" "$_HEAD_EPOCH"
    cmd=(
        "$VALIDATOR_PERF"
        --beacon-url "$(bn_url)"
        --pubkeys-file "${RUN_DIR}/rvc-pubkeys.txt"
    )
    if [[ "$_WINDOW_CLAMPED" -eq 1 ]]; then
        cmd+=(--from-epoch "$_WINDOW_FROM" --to-epoch "$_WINDOW_TO")
    else
        cmd+=(--epochs "$epochs")
    fi
    cmd+=(--allow-unfinalized --json)
    # DSR-0.2: prefer soak-persisted duties over live BN (pruned LH 404).
    if [[ -d "$duties_dir" && ! -L "$duties_dir" ]]; then
        cmd+=(--proposer-duties-dir "$duties_dir")
    fi
    if [[ ${#FAIL_UNDER_ARGS[@]} -gt 0 ]]; then
        for item in "${FAIL_UNDER_ARGS[@]}"; do
            cmd+=(--fail-under "$item")
        done
    fi

    set +e
    "${cmd[@]}" | _atomic_replace_stdin "$out"
    _pipe=("${PIPESTATUS[@]}" 1)
    set -e
    child_rc="${_pipe[0]}"
    write_rc="${_pipe[1]}"

    if [[ "$write_rc" -eq 2 ]]; then
        die_usage "refusing symlink chain.json: ${out}"
    fi
    if [[ "$write_rc" -ne 0 ]]; then
        die_infra "failed to write ${out}"
    fi
    chmod 600 "$out" || die_infra "failed to chmod ${out}"
    translate_perf_exit "$child_rc"
}

# Run validator_perf.py for each side of the Gloas activation, then write the
# verdict of both. The epoch is the one that rvc ran with.
run_gloas_report() {
    local config="${RUN_DIR}/rvc/config.toml"
    local duties_dir="${RUN_DIR}/proposer_duties" report="${RUN_DIR}/report.txt"
    local run_profile gloas_epoch="" before_from child_rc write_rc phase from to out text
    local -a cmd _pipe
    # run.json, so that --profile fast cannot skip the gate of a gloas run.
    run_profile="$(jq -r '.profile // empty' "${RUN_DIR}/run.json")"
    if [[ "$run_profile" != "gloas" && "${PROFILE:-}" != "gloas" ]]; then
        return 0
    fi
    if [[ -f "$config" && ! -L "$config" ]]; then
        gloas_epoch="$(sed -n 's/^gloas_fork_epoch = \([0-9][0-9]*\)$/\1/p' "$config")"
    fi
    if [[ -z "$gloas_epoch" ]]; then
        die_usage "no gloas_fork_epoch in a regular file at ${config} (produced by attach-rvc.sh)"
    fi
    # rvc attaches in epoch 0, so epoch 0 is not complete.
    before_from="$_WINDOW_FROM"
    if ((before_from < 1)); then
        before_from=1
    fi
    if ((before_from >= gloas_epoch || _WINDOW_TO < gloas_epoch)); then
        die_usage "epochs ${before_from}-${_WINDOW_TO} do not cover both sides of Gloas epoch ${gloas_epoch}"
    fi
    for phase in before after; do
        if [[ "$phase" == "before" ]]; then
            from="$before_from"
            to=$((gloas_epoch - 1))
        else
            from="$gloas_epoch"
            to="$_WINDOW_TO"
        fi
        cmd=(
            "$VALIDATOR_PERF" --beacon-url "$(bn_url)"
            --pubkeys-file "${RUN_DIR}/rvc-pubkeys.txt"
            --from-epoch "$from" --to-epoch "$to" --allow-unfinalized --json
        )
        if [[ -d "$duties_dir" && ! -L "$duties_dir" ]]; then
            cmd+=(--proposer-duties-dir "$duties_dir")
        fi
        out="${RUN_DIR}/chain-${phase}.json"
        set +e
        "${cmd[@]}" | _atomic_replace_stdin "$out"
        _pipe=("${PIPESTATUS[@]}" 1)
        set -e
        child_rc="${_pipe[0]}"
        write_rc="${_pipe[1]}"
        if [[ "$write_rc" -eq 2 ]]; then
            die_usage "refusing symlink chain-${phase}.json: ${out}"
        fi
        if [[ "$write_rc" -ne 0 ]]; then
            die_infra "failed to write ${out}"
        fi
        # 3 is degraded: devnet_gloas.py fails each duty that has no data.
        if [[ "$child_rc" -ne 0 && "$child_rc" -ne 3 ]]; then
            die_infra "validator_perf.py failed for the epochs ${phase} Gloas (exit ${child_rc})"
        fi
    done
    child_rc=0
    text="$(python3 "$DEVNET_GLOAS" --run-dir "$RUN_DIR" --rvc-log "${RVC_DIR}/rvc.log")" || child_rc=$?
    case "$child_rc" in
        0) GLOAS_FORK="pass" ;;
        4) GLOAS_FORK="fail" ;;
        *) die_infra "devnet_gloas.py failed (exit ${child_rc})" ;;
    esac
    {
        cat -- "$report"
        printf '\n--- Gloas activation at epoch %s ---\n%s\n' "$gloas_epoch" "$text"
    } | _atomic_replace_stdin "$report" || die_infra "failed to append the Gloas checks to ${report}"
}

run_client_report() {
    local rc=0
    validate_data_exists "metrics-start.txt" "${RUN_DIR}/metrics-start.txt" "soak.sh"
    validate_data_exists "metrics-end.txt" "${RUN_DIR}/metrics-end.txt" "soak.sh"
    validate_data_exists "samples.jsonl" "${RUN_DIR}/samples.jsonl" "soak.sh"

    set +e
    "$DEVNET_REPORT" report --run-dir "$RUN_DIR" >/dev/null
    rc=$?
    set -e
    case "$rc" in
        0) ;;
        2)
            die_usage "devnet_report.py report failed (exit 2)"
            ;;
        *)
            die_infra "devnet_report.py report failed (exit ${rc})"
            ;;
    esac
    if [[ ! -f "${RUN_DIR}/client.json" ]]; then
        die_infra "client.json missing after devnet_report.py report"
    fi
    if [[ ! -f "${RUN_DIR}/report.txt" ]]; then
        die_infra "report.txt missing after devnet_report.py report"
    fi
}

# K8 blocked total from metrics-end.txt (DSR-0.1). lstat + O_NOFOLLOW;
# does not follow a leaf symlink. Prints integer total; absent child on a
# non-empty readable scrape → 0. Exit 1 on missing/empty/malformed scrape.
# Sample line is Prometheus text: metric{labels} <value> [<timestamp>];
# parse the value field (not $NF), require an exact non-negative integer.
_end_scrape_k8_blocked_total() {
    python3 -c '
import os
import re
import stat
import sys

path = sys.argv[1]
nofollow = getattr(os, "O_NOFOLLOW", 0)
try:
    st = os.lstat(path)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
    sys.exit(1)
fd = -1
try:
    fd = os.open(path, os.O_RDONLY | nofollow)
    data = b""
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        data += chunk
        if len(data) > 64 * 1024 * 1024:
            sys.exit(1)
except OSError:
    sys.exit(1)
finally:
    if fd >= 0:
        os.close(fd)
try:
    text = data.decode("utf-8")
except UnicodeDecodeError:
    sys.exit(1)
if not text.strip():
    sys.exit(1)
pat = re.compile(
    r"^rvc_slashing_protection_checks_total\{[^}]*result=\"blocked\".*$",
    re.M,
)
lines = pat.findall(text)
if not lines:
    print(0)
    sys.exit(0)
# metric{labels} <value> [<optional timestamp>] — value is field 2.
parts = lines[-1].split()
if len(parts) < 2:
    sys.exit(1)
raw = parts[1]
if not re.fullmatch(r"[0-9]+", raw):
    sys.exit(1)
print(int(raw))
sys.exit(0)
' "${RUN_DIR}/metrics-end.txt"
}

assert_no_blocked() {
    # Valid end scrape: absent blocked → end=0 (absent-as-0). Empty /
    # unreadable / malformed scrape fails closed (never healthy via absence).
    # client.json: no blocked rows OR all end==0 without monotonic_violation.
    local blocked_end
    if ! blocked_end="$(_end_scrape_k8_blocked_total)"; then
        S7_BLOCKED="fail"
        log_warn "K8 blocked scrape missing or unreadable in metrics-end.txt"
        return 0
    fi
    if [[ "$blocked_end" -gt 0 ]]; then
        S7_BLOCKED="fail"
        log_warn "K8 blocked > 0 in metrics-end.txt (${blocked_end})"
        return 0
    fi
    if jq -e '
        (.counters.rvc_slashing_protection_checks_total) as $rows
        | ($rows | type) == "array"
          and (
              [$rows[] | select(.labels.result == "blocked")] as $blocked
              | ($blocked | length) == 0
                or ($blocked | all(
                    (.end | type == "number")
                    and (.end == 0)
                    and (.monotonic_violation != true)
                ))
          )
    ' "${RUN_DIR}/client.json" >/dev/null; then
        S7_BLOCKED="pass"
    else
        S7_BLOCKED="fail"
        log_warn "K8 blocked > 0 or unreadable in client.json"
    fi
}

_client_has_family() {
    local name="${1:-}"
    jq -e --arg n "$name" '
        (.counters | has($n))
        or (.histograms | has($n))
        or (.gauges | has($n))
    ' "${RUN_DIR}/client.json" >/dev/null
}

assert_s5a_presence() {
    local row kid name missing=""
    S5A_PRESENCE="pass"
    MISSING_FAMILIES=""
    for row in "${_K_ROWS[@]}"; do
        kid="${row%% *}"
        name="${row#* }"
        if _client_has_family "$name"; then
            continue
        fi
        S5A_PRESENCE="fail"
        if [[ -z "$missing" ]]; then
            missing="${kid} ${name}"
        else
            missing="${missing}, ${kid} ${name}"
        fi
    done
    MISSING_FAMILIES="$missing"
}

_jq_nonzero() {
    local kind="${1:-}"
    local name="${2:-}"
    case "$kind" in
        counter)
            jq -e --arg n "$name" '
                ((.counters[$n] // []) | map(.delta // 0) | add) > 0
            ' "${RUN_DIR}/client.json" >/dev/null
            ;;
        histogram)
            jq -e --arg n "$name" '
                ((.histograms[$n] // []) | map(.samples // 0) | add) > 0
            ' "${RUN_DIR}/client.json" >/dev/null
            ;;
        gauge)
            jq -e --arg n "$name" '
                ((.gauges[$n] // [])
                 | map([(.last // 0), (.max // 0)] | max)
                 | map(select(. != null))
                 | any(. != 0))
            ' "${RUN_DIR}/client.json" >/dev/null
            ;;
        *)
            return 1
            ;;
    esac
}

assert_s5b_liveness() {
    local missing=""
    S5B_LIVENESS="pass"
    MISSING_LIVENESS=""
    if ! _jq_nonzero counter rvc_orchestrator_slots_processed_total; then
        missing="K1 rvc_orchestrator_slots_processed_total"
    fi
    if ! _jq_nonzero histogram rvc_orchestrator_slot_processing_duration_seconds; then
        if [[ -n "$missing" ]]; then
            missing="${missing}, K3 rvc_orchestrator_slot_processing_duration_seconds"
        else
            missing="K3 rvc_orchestrator_slot_processing_duration_seconds"
        fi
    fi
    if ! _jq_nonzero counter rvc_attestations_total; then
        if [[ -n "$missing" ]]; then
            missing="${missing}, K4 rvc_attestations_total"
        else
            missing="K4 rvc_attestations_total"
        fi
    fi
    if ! _jq_nonzero counter rvc_aggregations_total; then
        if [[ -n "$missing" ]]; then
            missing="${missing}, K5 rvc_aggregations_total"
        else
            missing="K5 rvc_aggregations_total"
        fi
    fi
    if ! _jq_nonzero histogram rvc_signing_duration_seconds; then
        if [[ -n "$missing" ]]; then
            missing="${missing}, K7 rvc_signing_duration_seconds"
        else
            missing="K7 rvc_signing_duration_seconds"
        fi
    fi
    if ! _jq_nonzero counter rvc_duties_fetched_total; then
        if [[ -n "$missing" ]]; then
            missing="${missing}, K11 rvc_duties_fetched_total"
        else
            missing="K11 rvc_duties_fetched_total"
        fi
    fi
    if ! _jq_nonzero gauge rvc_bn_health_tier; then
        if [[ -n "$missing" ]]; then
            missing="${missing}, K12 rvc_bn_health_tier"
        else
            missing="K12 rvc_bn_health_tier"
        fi
    fi
    if [[ -n "$missing" ]]; then
        S5B_LIVENESS="fail"
        MISSING_LIVENESS="$missing"
    fi
}

_merged_annotations() {
    local extra='[]'
    if [[ ${#ANNOTATIONS[@]} -gt 0 ]]; then
        extra="$(printf '%s\n' "${ANNOTATIONS[@]}" | jq -R . | jq -s -c 'map(select(. != ""))')"
    fi
    jq -c -n \
        --argjson extra "$extra" \
        --argjson client "$(jq -c '.annotations // []' "${RUN_DIR}/client.json")" \
        '($client + $extra) | unique'
}

_report_exit_code() {
    if [[ "$S7_BLOCKED" != "pass" || "$S5A_PRESENCE" != "pass" || "$S5B_LIVENESS" != "pass" ]]; then
        printf '3\n'
        return 0
    fi
    if [[ "$PERF_MAPPED_EXIT" -eq 4 || "$GLOAS_FORK" == "fail" ]]; then
        printf '4\n'
        return 0
    fi
    if [[ "$PERF_MAPPED_EXIT" -eq 3 ]]; then
        printf '3\n'
        return 0
    fi
    printf '0\n'
}

write_verdict() {
    local dest="${RUN_DIR}/verdict.json"
    local generated_at run_id verdict exit_code annotations
    local -a _pipe
    local jq_rc=0 write_rc=0

    generated_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    run_id="$(jq -r '.run_id // empty' "${RUN_DIR}/run.json" 2>/dev/null || true)"
    if [[ -z "$run_id" || "$run_id" == "null" ]]; then
        die_usage "run.json missing run_id (produced by run.sh)"
    fi
    exit_code="$(_report_exit_code)"
    if [[ "$exit_code" -eq 0 ]]; then
        verdict="pass"
    else
        verdict="fail"
    fi
    annotations="$(_merged_annotations)"

    set +e
    jq -S -n \
        --arg generated_at "$generated_at" \
        --arg run_id "$run_id" \
        --arg verdict "$verdict" \
        --argjson exit_code "$exit_code" \
        --arg s5a "$S5A_PRESENCE" \
        --arg s5b "$S5B_LIVENESS" \
        --arg s7 "$S7_BLOCKED" \
        --arg chain "$CHAIN_THRESHOLDS" \
        --arg gloas "$GLOAS_FORK" \
        --argjson annotations "$annotations" \
        '{
            annotations: $annotations,
            exit_code: $exit_code,
            gates: ({
                chain_thresholds: $chain,
                s5a_presence: $s5a,
                s5b_liveness: $s5b,
                s7_blocked: $s7
            } + if $gloas == "" then {} else {gloas_fork: $gloas} end),
            generated_at: $generated_at,
            run_id: $run_id,
            schema_version: 1,
            verdict: $verdict
        }' | _atomic_replace_stdin "$dest"
    _pipe=("${PIPESTATUS[@]}" 1)
    set -e
    jq_rc="${_pipe[0]}"
    write_rc="${_pipe[1]}"
    if [[ "$write_rc" -eq 2 ]]; then
        die_usage "refusing symlink verdict.json: ${dest}"
    fi
    if [[ "$jq_rc" -ne 0 || "$write_rc" -ne 0 ]]; then
        die_infra "failed to write ${dest}"
    fi
    chmod 600 "$dest" || die_infra "failed to chmod ${dest}"
}

_render_chain_half() {
    jq -s -r '
        def scrub:
            tostring | gsub("[\u0000-\u001f\u007f-\u009f]"; "?");
        def dash: if . == null then "—" else scrub end;
        def pct:
            if . == null then "—"
            else ((. * 10000 | round) / 100 | tostring)
            end;
        def abbr:
            if . == null then "—"
            else
                (tostring | if startswith("0x") then .[2:] else . end) as $b
                | ("0x" + $b[0:4] + "…" + $b[-4:] | scrub)
            end;
        def incl:
            if . == null then "—/—"
            else ((.included | dash) + "/" + (.scheduled | dash))
            end;
        .[0] as $client | .[1] as $chain
        | ($client.window // {}) as $w
        | ($client.run // {}) as $run
        | (
            [
                "--- chain ---",
                (
                    "soak window: slots "
                    + (($w.start_slot | dash)) + "–" + (($w.end_slot | dash))
                    + " (" + (($w.slots | dash)) + " slots, "
                    + (($w.epochs | dash)) + " epochs)"
                    + "  key_range: " + (($run.key_range // []) | tostring)
                ),
                "",
                "pubkey  index  status  active epochs  part%  src%  tgt%  head%  missed  incl/sched  sync%  Δbal ETH  eff%  APR%"
            ]
            + [
                ($chain.validators // [])[]
                | (
                    (.pubkey | abbr) + "  " + (.index | dash) + "  "
                    + (.status | dash) + "  " + (.active_epochs | dash) + "  "
                    + (.participation_rate | pct) + "  " + (.source_rate | pct) + "  "
                    + (.target_rate | pct) + "  " + (.head_rate | pct) + "  "
                    + (.missed_attestations | dash) + "  " + ((.proposals) | incl) + "  "
                    + ((.sync.participation_rate // null) | pct) + "  "
                    + (if .balance.delta_gwei == null then "—"
                       else ((.balance.delta_gwei / 1000000000) | tostring) end)
                    + "  " + (.attester_effectiveness | pct) + "  "
                    + (.estimated_apr | pct)
                )
            ]
            + [
                "",
                (
                    "validators: " + (($chain.aggregate.validators // 0) | tostring)
                    + "  ("
                    + (
                        ($chain.aggregate.by_status // {})
                        | to_entries
                        | map((.key | scrub) + ": " + (.value | dash))
                        | join(", ")
                    )
                    + ")"
                ),
                (
                    "window: epochs "
                    + (($chain.window.from_epoch | dash)) + "–"
                    + (($chain.window.to_epoch | dash))
                ),
                (
                    "part% " + (($chain.aggregate.participation_rate) | pct)
                    + "  src% " + (($chain.aggregate.source_rate) | pct)
                    + "  tgt% " + (($chain.aggregate.target_rate) | pct)
                    + "  head% " + (($chain.aggregate.head_rate) | pct)
                    + "  eff% " + (($chain.aggregate.attester_effectiveness) | pct)
                ),
                (
                    "missed " + (($chain.aggregate.missed_attestations | dash))
                    + "  incl/sched " + (($chain.aggregate.proposals) | incl)
                    + "  consensus_reward_gwei "
                    + (($chain.aggregate.consensus_reward_gwei | dash))
                    + "  APR% " + (($chain.aggregate.estimated_apr) | pct)
                ),
                "",
                "DEGRADED:"
            ]
            + [
                ($chain.degradations // [])[]
                | ((.metric | dash) + "  " + (.reason | dash) + "  " + (.scope | dash))
            ]
            | join("\n")
        ) + "\n"
    ' "${RUN_DIR}/client.json" "${RUN_DIR}/chain.json"
}

append_chain_half() {
    local dest="${RUN_DIR}/report.txt"
    local -a _pipe
    local jq_rc=0 write_rc=0
    if [[ ! -f "$dest" ]]; then
        die_infra "report.txt missing before chain-half append"
    fi
    set +e
    {
        cat -- "$dest"
        printf '\n'
        _render_chain_half
    } | _atomic_replace_stdin "$dest"
    _pipe=("${PIPESTATUS[@]}" 1)
    set -e
    jq_rc="${_pipe[0]}"
    write_rc="${_pipe[1]}"
    if [[ "$write_rc" -eq 2 ]]; then
        die_usage "refusing symlink report.txt: ${dest}"
    fi
    if [[ "$jq_rc" -ne 0 || "$write_rc" -ne 0 ]]; then
        die_infra "failed to append chain half to ${dest}"
    fi
    chmod 600 "$dest" || die_infra "failed to chmod ${dest}"
}

apply_report_exit() {
    if [[ "$S7_BLOCKED" != "pass" ]]; then
        die_health "K8 blocked > 0 or unreadable"
    fi
    if [[ "$S5A_PRESENCE" != "pass" ]]; then
        die_health "K family missing: ${MISSING_FAMILIES}"
    fi
    if [[ "$S5B_LIVENESS" != "pass" ]]; then
        die_health "S5b liveness failed: ${MISSING_LIVENESS}"
    fi
    if [[ "$PERF_MAPPED_EXIT" -eq 4 ]]; then
        die_kpi "validator_perf.py KPI threshold breach (exit 4)"
    fi
    if [[ "$GLOAS_FORK" == "fail" ]]; then
        die_kpi "a duty failed before or after the Gloas activation; see gloas.json"
    fi
    if [[ "$PERF_MAPPED_EXIT" -eq 3 ]]; then
        die_health "validator_perf.py degraded (exit 3) under --strict"
    fi
}

print_report_plan() {
    log_info "report plan:"
    log_info "  run dir: ${RUN_DIR}"
    log_info "  validator_perf: ${VALIDATOR_PERF}"
    log_info "  devnet_report: ${DEVNET_REPORT}"
    if [[ ${#FAIL_UNDER_ARGS[@]} -gt 0 ]]; then
        log_info "  fail-under: ${FAIL_UNDER_ARGS[*]}"
    fi
    if [[ "$STRICT" == "1" ]]; then
        log_info "  strict: on"
    fi
}

main() {
    parse_report_flags "$@"
    require_chain_1337
    if [[ -z "${RUN_DIR:-}" ]]; then
        die_usage "--run-dir is required"
    fi
    resolve_run_dir >/dev/null
    require_cmd jq
    require_cmd python3
    unset MNEMONIC || true
    if [[ -n "${PROFILE:-}" ]]; then
        resolve_profile "$PROFILE"
    fi
    _apply_fail_under_from_env

    if [[ "$DRY_RUN" == "1" ]]; then
        print_report_plan
        log_success "dry-run complete"
        return 0
    fi

    validate_data_exists "rvc.json" "${RUN_DIR}/rvc.json" "attach-rvc.sh"
    validate_data_exists "run.json" "${RUN_DIR}/run.json" "run.sh"
    _apply_fail_under_from_run_json

    write_rvc_pubkeys
    run_chain_report
    run_client_report
    assert_no_blocked
    assert_s5a_presence
    assert_s5b_liveness
    append_chain_half
    run_gloas_report
    write_verdict
    apply_report_exit

    if [[ ${#ANNOTATIONS[@]} -gt 0 ]]; then
        log_info "annotations: ${ANNOTATIONS[*]}"
    fi
    log_success "report ok"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi

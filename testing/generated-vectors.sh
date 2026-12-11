#!/usr/bin/env bash
# Verify or regenerate the checked-in pyspec artifacts in testing/generated.lock.
# Archive download is testing/fetch-vectors.sh (one cache, one consensus-specs pin).
# verify needs no Python. regen re-runs each pinned recipe (nightly).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "${REPO_ROOT:-}" ]]; then
    REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
else
    REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"
fi
LOCK="${VECTORS_LOCK:-$REPO_ROOT/testing/generated.lock}"

# bash 3.2: unquoted regex on the RHS of =~.
TAG_RE='^[A-Za-z0-9._-]+$'
SHA_RE='^[0-9a-f]{64}$'
PY_RE='^[0-9]+\.[0-9]+\.[0-9]+$'
SCRIPT_RE='^scripts/[A-Za-z0-9._-]+\.py$'
OUTPUT_PREFIX='crates/vc/rvc-spec-vectors/vectors-generated/'
ARGV_TOKEN_RE='^(--[A-Za-z0-9-]+|0x[0-9a-fA-F]+|[A-Za-z0-9._-]+)$'

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

require_sha() {
    local sha="$1"
    sha="$(printf '%s' "$sha" | tr 'A-F' 'a-f')"
    if [[ ! "$sha" =~ $SHA_RE ]]; then
        die "invalid sha256 '$sha' in $LOCK
hint: each archive line needs a 64-character hex digest"
    fi
}

file_digest() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$file" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$file" | awk '{ print $1 }'
    else
        die "need sha256sum or shasum to verify $file"
    fi
}

# Darwin sha256sum -c treats empty/short checksums as success, so compare 64-hex values.
verify_file() {
    local file="$1" expected="$2" actual
    expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
    if [[ ! "$expected" =~ $SHA_RE ]]; then
        printf 'error: invalid sha256 (want 64 hex chars): %s\n' "$expected" >&2
        printf '  file: %s\n' "$file" >&2
        return 1
    fi
    actual="$(file_digest "$file" | tr 'A-F' 'a-f')"
    if [[ ! "$actual" =~ $SHA_RE ]]; then
        printf 'error: could not hash %s\n' "$file" >&2
        return 1
    fi
    if [[ "$actual" != "$expected" ]]; then
        printf 'error: digest mismatch: %s\n' "$file" >&2
        printf '  expected: %s\n' "$expected" >&2
        printf '  actual:   %s\n' "$actual" >&2
        return 1
    fi
}

# KEY=VALUE reader for a [[generated]] block file (same shape as SPEC_TAG=).
kv_from() {
    local file="$1" key="$2" out rc
    set +e
    out="$(awk -F= -v k="$key" '
        $1 == k {
            print substr($0, index($0, "=") + 1)
            c++
        }
        END { if (c > 1) exit 2; if (!c) exit 1 }
    ' "$file")"
    rc=$?
    set -e
    if [[ "$rc" -eq 2 ]]; then
        die "duplicate '$key' in generated entry
file: $file"
    fi
    if [[ "$rc" -ne 0 ]]; then
        return 1
    fi
    printf '%s' "$out"
}

require_generated_field() {
    local name="$1" val="$2"
    if [[ -z "$val" ]]; then
        die "generated entry missing or empty '$name' in $LOCK
hint: [[generated]] requires id, python, pip, script, argv, output, sha256 (empty field fails verify)"
    fi
}

require_relpath() {
    local what="$1" rel="$2"
    case "$rel" in
        "" | /* | *..*)
            die "invalid $what '$rel' in $LOCK
hint: $what must be a relative path without '..'"
            ;;
    esac
}

# Split [[generated]] KEY=VALUE blocks into temp files; print their paths.
split_generated_blocks() {
    local dest="$1"
    mkdir -p "$dest"
    awk -v dir="$dest" '
        /^\[\[generated\]\]$/ {
            if (out != "") close(out)
            n++
            out = sprintf("%s/%d", dir, n)
            print "" > out
            print out
            next
        }
        out != "" && $1 == "archive" { close(out); out = ""; next }
        out != "" && /^\[\[/ { close(out); out = ""; next }
        out != "" && /^[[:space:]]*#/ { next }
        out != "" && /^[[:space:]]*$/ { close(out); out = ""; next }
        out != "" { print > out }
        END { if (out != "") close(out) }
    ' "$LOCK"
}

recipe_mentions_forbidden() {
    local script="$1"
    grep -nE 'rvc|vectors-generated' -- "$script" >/dev/null 2>&1
}

assert_recipe_has_no_rsvc_path() {
    local script="$1"
    if recipe_mentions_forbidden "$script"; then
        printf 'error: recipe script references an rs-vc path or output: %s\n' "$script" >&2
        grep -nE 'rvc|vectors-generated' -- "$script" >&2 || true
        printf 'hint: ADR-005 — import eth-ssz-specs only; pass --out via argv\n' >&2
        exit 1
    fi
}

# pip=eth-ssz-specs==0.1.0 -r <id>/requirements.txt with hashes for the full wheel closure.
hashed_requirements_rel() {
    printf '%s%s/requirements.txt' "$OUTPUT_PREFIX" "$gen_id"
}

assert_hashed_requirements() {
    local rel req n
    rel="$(hashed_requirements_rel)"
    if [[ "$gen_pip" != "eth-ssz-specs==0.1.0 -r $rel" ]]; then
        die "invalid generated pip '$gen_pip' in $LOCK
hint: want \`eth-ssz-specs==0.1.0 -r $rel\` pinning the full wheel closure with --hash=sha256"
    fi
    require_relpath pip_requirements "$rel"
    req="$REPO_ROOT/$rel"
    [[ -f "$req" ]] || die "hashed requirements not found: $req
hint: pin eth-ssz-specs, pydantic, pydantic-core, and their wheels with --hash=sha256"
    grep -q '^eth-ssz-specs==0\.1\.0' "$req" \
        || die "hashed requirements must pin eth-ssz-specs==0.1.0: $req"
    grep -q '^pydantic==' "$req" \
        || die "hashed requirements must pin pydantic (full pip closure): $req"
    grep -q '^pydantic-core==' "$req" \
        || die "hashed requirements must pin pydantic-core (full pip closure): $req"
    n="$(grep -cE -- '--hash=sha256:[0-9a-f]{64}' "$req" || true)"
    if [[ "$n" -lt 2 ]]; then
        die "hashed requirements must include --hash=sha256 for every wheel in the closure (got $n): $req"
    fi
}

# Load one [[generated]] block; sets gen_* globals (bash 3.2 has no assoc arrays).
load_generated_entry() {
    local block="$1"
    gen_id="$(kv_from "$block" id || true)"
    gen_python="$(kv_from "$block" python || true)"
    gen_pip="$(kv_from "$block" pip || true)"
    gen_script="$(kv_from "$block" script || true)"
    gen_argv="$(kv_from "$block" argv || true)"
    gen_output="$(kv_from "$block" output || true)"
    gen_sha="$(kv_from "$block" sha256 || true)"

    require_generated_field id "$gen_id"
    require_generated_field python "$gen_python"
    require_generated_field pip "$gen_pip"
    require_generated_field script "$gen_script"
    require_generated_field argv "$gen_argv"
    require_generated_field output "$gen_output"
    require_generated_field sha256 "$gen_sha"

    if [[ ! "$gen_id" =~ $TAG_RE ]]; then
        die "invalid generated id '$gen_id' in $LOCK
hint: id must match $TAG_RE (no slashes)"
    fi
    if [[ ! "$gen_python" =~ $PY_RE ]]; then
        die "invalid generated python '$gen_python' in $LOCK
hint: record the exact patch version (e.g. 3.13.7); verify does not require the local interpreter to match"
    fi
    assert_hashed_requirements
    if [[ ! "$gen_script" =~ $SCRIPT_RE ]]; then
        die "invalid generated script '$gen_script' in $LOCK
hint: script must be scripts/<name>.py"
    fi
    require_relpath output "$gen_output"
    require_relpath script "$gen_script"
    if [[ "$gen_output" != "${OUTPUT_PREFIX}${gen_id}/roots.yaml" &&
        "$gen_output" != "${OUTPUT_PREFIX}${gen_id}/signing_roots.yaml" ]]; then
        die "generated output '$gen_output' must be ${OUTPUT_PREFIX}${gen_id}/roots.yaml or signing_roots.yaml"
    fi
    validate_generated_argv
    require_sha "$gen_sha"
}

# argv is space-separated tokens: --out <output> then optional --gloas-out <path>
# and --flag 0xhex pairs (4.0 / 5.13a).
validate_generated_argv() {
    local tok expected gloas_out
    expected="--out $gen_output"
    if [[ "$gen_argv" != "$expected" && "$gen_argv" != "$expected "* ]]; then
        die "generated argv '$gen_argv' must start with '--out $gen_output'"
    fi
    # shellcheck disable=SC2086
    set -- $gen_argv
    if [[ "$1" != "--out" || "$2" != "$gen_output" ]]; then
        die "generated argv '$gen_argv' must start with '--out $gen_output'"
    fi
    shift 2
    if [[ "${1:-}" == "--gloas-out" ]]; then
        gloas_out="${2:-}"
        [[ -n "$gloas_out" ]] || die "generated argv missing value for --gloas-out"
        require_relpath gloas-out "$gloas_out"
        case "$gloas_out" in
            "${OUTPUT_PREFIX}"*) ;;
            *)
                die "generated --gloas-out '$gloas_out' must start with $OUTPUT_PREFIX"
                ;;
        esac
        shift 2
    fi
    for tok in "$@"; do
        if [[ ! "$tok" =~ $ARGV_TOKEN_RE ]]; then
            die "invalid generated argv token '$tok' in $LOCK
hint: extra tokens must be --flags, 0x-prefixed hex (fork version / GVR), or a spec tag"
        fi
    done
}

foreach_generated() {
    local cb="$1" work blocks block
    work="$(mktemp -d)"
    blocks="$(split_generated_blocks "$work")" || {
        rm -rf -- "$work"
        die "failed to parse [[generated]] entries in $LOCK"
    }
    if [[ -z "$blocks" ]]; then
        rm -rf -- "$work"
        die "no [[generated]] entries in $LOCK
hint: add a [[generated]] block with id, python, pip, script, argv, output, sha256"
    fi
    while IFS= read -r block; do
        [[ -n "$block" ]] || continue
        load_generated_entry "$block"
        "$cb"
    done <<< "$blocks"
    rm -rf -- "$work"
}

verify_one_generated() {
    local script_path output_path
    script_path="$REPO_ROOT/$gen_script"
    output_path="$REPO_ROOT/$gen_output"
    [[ -f "$script_path" ]] || die "generated script not found: $script_path"
    assert_recipe_has_no_rsvc_path "$script_path"
    [[ -f "$output_path" ]] || die "generated output not found: $output_path"
    verify_file "$output_path" "$gen_sha" || die "generated digest mismatch for id '$gen_id'"
    echo "generated ok: $gen_id ($gen_output)"
}

regen_one_generated() {
    local script_path output_path venv wheeld req rel pyver f actual seen
    script_path="$REPO_ROOT/$gen_script"
    output_path="$REPO_ROOT/$gen_output"
    [[ -f "$script_path" ]] || die "generated script not found: $script_path"
    assert_recipe_has_no_rsvc_path "$script_path"

    command -v python3 >/dev/null 2>&1 || die "python3 is required for regen (need >= 3.12)"
    python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' \
        || die "python3 >= 3.12 is required (got $(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])'))"
    pyver="$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
    echo "regen python: $pyver (lock records $gen_python)"
    if [[ "$pyver" != "$gen_python" ]]; then
        printf 'warning: local python %s differs from lock python %s (artifact must stay byte-identical)\n' \
            "$pyver" "$gen_python" >&2
    fi

    rel="$(hashed_requirements_rel)"
    req="$REPO_ROOT/$rel"

    venv="$(mktemp -d)"
    wheeld="$(mktemp -d)"
    if ! python3 -m venv "$venv"; then
        rm -rf -- "$venv" "$wheeld"
        die "python3 -m venv failed"
    fi
    if ! "$venv/bin/python" -m pip download --disable-pip-version-check \
        --require-hashes --only-binary :all: -d "$wheeld" -r "$req"; then
        rm -rf -- "$venv" "$wheeld"
        die "pip download --require-hashes failed: $rel"
    fi
    seen=0
    for f in "$wheeld"/*; do
        if [[ ! -e "$f" ]]; then
            continue
        fi
        if [[ ! -f "$f" ]]; then
            rm -rf -- "$venv" "$wheeld"
            die "non-file in pip download dir: $f"
        fi
        case "$f" in
            *.whl) ;;
            *)
                rm -rf -- "$venv" "$wheeld"
                die "refusing non-wheel download (unhashed install would follow): $f"
                ;;
        esac
        actual="$(file_digest "$f" | tr 'A-F' 'a-f')"
        if ! grep -qE -- "--hash=sha256:$actual" "$req"; then
            rm -rf -- "$venv" "$wheeld"
            die "unhashed wheel would be installed: $f ($actual)
hint: add --hash=sha256:$actual to $rel"
        fi
        seen=1
    done
    if [[ "$seen" -ne 1 ]]; then
        rm -rf -- "$venv" "$wheeld"
        die "pip download produced no wheels for $rel"
    fi
    if ! "$venv/bin/python" -m pip install --disable-pip-version-check -q \
        --require-hashes --only-binary :all: --no-index --find-links "$wheeld" -r "$req"; then
        rm -rf -- "$venv" "$wheeld"
        die "pip install --require-hashes --no-index failed: $rel"
    fi

    mkdir -p "$(dirname -- "$output_path")"
    # shellcheck disable=SC2086
    set -- $gen_argv
    if ! (
        cd "$REPO_ROOT"
        PYTHONHASHSEED=0 "$venv/bin/python" "$gen_script" "$@"
    ); then
        rm -rf -- "$venv" "$wheeld"
        die "recipe failed: $gen_script"
    fi
    rm -rf -- "$venv" "$wheeld"

    echo "wrote $gen_output (sha256 $(file_digest "$output_path"))"
}

verify_all_generated() {
    foreach_generated verify_one_generated
}

regen_all_generated() {
    foreach_generated regen_one_generated
}


[[ -f "$LOCK" ]] || die "lock file not found: $LOCK"

cmd="${1:-verify}"
case "$cmd" in
    verify)
        verify_all_generated
        ;;
    regen)
        regen_all_generated
        ;;
    *)
        die "unknown command '$cmd' (want verify or regen)"
        ;;
esac

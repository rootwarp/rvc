#!/usr/bin/env bash
# Fetch the pinned CAIDA RouteViews pfx2as archives, verify them, and join them into the one file
# that cl-p2p reads as `asn_table`. Fails closed.
#
# Each .gz must match its pinned sha256 before it is decompressed, and the joined file (IPv4, then
# IPv6) must match the pinned sha256 before it gets its name. Any mismatch exits 1 at once: no
# retry and no fallback. A failed run leaves no routeviews.pfx2as, also not one of an earlier run.
# The data stays on this host: the CAIDA terms do not let us pass it on (testing/asn/README.md).
#
# Usage: fetch-pfx2as.sh [MANIFEST]
#   MANIFEST defaults to testing/asn/manifest.toml
# Env: ASN_OUT_DIR           the output directory (default target/asn of this repository)
#      ASN_ALLOW_FILE_URLS=1 test mode: also take file:// URLs from the manifest
#
# Exit codes: 0 ok, 1 integrity, manifest or download failure, 2 missing tool. Works on bash 3.2.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
manifest="${1:-$here/manifest.toml}"
out_dir="${ASN_OUT_DIR:-$here/../../target/asn}"

die() { echo "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || { echo "$1 required${2:+ ($2)}" >&2; exit 2; }; }

need python3 ">=3.11, for tomllib"
need curl
need gzip
if command -v sha256sum >/dev/null; then
  digest() { sha256sum <"$1" | cut -d' ' -f1; }
else
  need shasum "or sha256sum"
  digest() { shasum -a 256 <"$1" | cut -d' ' -f1; }
fi
size() { wc -c <"$1" | tr -d ' '; }

mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"
out="$out_dir/routeviews.pfx2as"
# From here on, only a run that ends well leaves the file.
rm -f "$out"

# Row 1 is the table: sha256, max_bytes. Then one row per archive, IPv4 first: family, url, sha256,
# max_bytes. A command substitution, so that an invalid manifest stops the script.
rows="$(python3 -I - "$manifest" "${ASN_ALLOW_FILE_URLS:-0}" <<'PY'
import re, sys, tomllib

SHA256 = re.compile(r"[0-9a-f]{64}")
HTTPS = r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+\.gz"
URL = re.compile(HTTPS + r"|file:///[^\s]+\.gz" if sys.argv[2] == "1" else HTTPS)
MAX_TABLE_BYTES = 64 << 20  # ip_asn::MAX_TABLE_BYTES

path = sys.argv[1]
def fail(msg):
    sys.exit(f"manifest {path}: {msg}")
def text(table, key, pattern, what):
    value = table.get(key)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        fail(f"{what}: {key} = {value!r} is missing or malformed")
    return value
def limit(table, what):
    value = table.get("max_bytes")
    if type(value) is not int or not 0 < value <= MAX_TABLE_BYTES:
        fail(f"{what}: max_bytes = {value!r} is not in 1..={MAX_TABLE_BYTES}")
    return str(value)

try:
    with open(path, "rb") as f:
        manifest = tomllib.load(f)
except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
    fail(str(e))
table = manifest.get("table")
if not isinstance(table, dict):
    fail("no [table]")
print("\t".join([text(table, "sha256", SHA256, "table"), limit(table, "table")]))
archives = manifest.get("archive")
if not isinstance(archives, list) or not all(isinstance(a, dict) for a in archives):
    fail("no [[archive]] entries")
if [a.get("family") for a in archives] != ["ipv4", "ipv6"]:
    fail("want two [[archive]] entries, family ipv4 and then ipv6")
for a in archives:
    family = a["family"]
    print("\t".join([family, text(a, "url", URL, family), text(a, "sha256", SHA256, family), limit(a, family)]))
PY
)" || exit 1

work="$(mktemp -d "$out_dir/.fetch.XXXXXX")"
trap 'rm -rf "$work"' EXIT

joined="$work/joined"
: >"$joined"
{
  IFS=$'\t' read -r table_sha table_max
  while IFS=$'\t' read -r family url sha max; do
    archive="$work/$family.gz"
    echo "fetch $url"
    curl --fail --silent --show-error --location \
      --proto '=https,file' --proto-redir '=https' \
      --connect-timeout 30 --max-time 600 --max-filesize "$max" \
      -o "$archive" "$url" </dev/null \
      || die "DOWNLOAD FAILED $family from $url (no retry)"
    got="$(digest "$archive")"
    [[ "$got" == "$sha" ]] || die "SHA256 MISMATCH $family archive: expected $sha got $got"
    # `head` bounds the disk use. The pipe fails when it cuts, and the size check covers the rest.
    gzip -dc <"$archive" | head -c "$((table_max + 1))" >>"$joined" \
      || die "DECOMPRESS FAILED $family archive, or it is over $table_max bytes"
    [[ "$(size "$joined")" -le "$table_max" ]] || die "TOO LARGE: the table is over $table_max bytes"
    echo "ok $family archive $sha"
  done
} <<<"$rows"

got="$(digest "$joined")"
[[ "$got" == "$table_sha" ]] || die "SHA256 MISMATCH table: expected $table_sha got $got"
chmod 0644 "$joined"
mv -f "$joined" "$out"
echo "ok $out ($(size "$out") bytes)"
echo "asn_table_sha256 = \"$table_sha\""

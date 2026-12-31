#!/usr/bin/env bash
# Offline tests for testing/asn/fetch-pfx2as.sh. Run: bash testing/asn/tests/fetch-pfx2as.test.sh
# The archives are small synthetic .gz files behind file:// URLs. No network and no CAIDA data.
# Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../fetch-pfx2as.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp" # a stray relative write lands in the temp dir, never in the checkout

passed=0 failed=0
ok() { passed=$((passed + 1)); echo "ok   - $1"; }
bad() {
  failed=$((failed + 1)); echo "FAIL - $1"
  sed 's/^/       /' "$tmp/log"
}
digest() {
  if command -v sha256sum >/dev/null; then sha256sum <"$1"; else shasum -a 256 <"$1"; fi | cut -d' ' -f1
}

printf '198.51.100.0\t24\t64500\n203.0.113.0\t24\t64501_64510\n' >v4.txt
printf '2001:db8::\t32\t64500\n' >v6.txt
gzip -nc v4.txt >v4.gz
gzip -nc v6.txt >v6.gz
cat v4.txt v6.txt >want
v4_sha=$(digest v4.gz) v6_sha=$(digest v6.gz) table_sha=$(digest want)
wrong=$(printf '0%.0s' {1..64})
out="$tmp/out/routeviews.pfx2as"

# manifest <v4 url> <v4 sha256> <v6 sha256> <table sha256> <table max_bytes>
manifest() {
  cat >manifest.toml <<TOML
[table]
sha256 = "$4"
max_bytes = $5
[[archive]]
family = "ipv4"
url = "$1"
sha256 = "$2"
max_bytes = 4096
[[archive]]
family = "ipv6"
url = "file://$tmp/v6.gz"
sha256 = "$3"
max_bytes = 4096
TOML
}
good() { manifest "file://$tmp/v4.gz" "$v4_sha" "$v6_sha" "$table_sha" 4096; }
run() { ASN_OUT_DIR="$tmp/out" ASN_ALLOW_FILE_URLS="${files:-1}" "$BASH" "$script" "$tmp/manifest.toml" >log 2>&1; }

# refused <name> <message>: the run fails with the message and leaves an empty output directory,
# also when an earlier run left a table there.
refused() {
  local rc=0
  rm -rf out && mkdir out && echo stale >"$out"
  run || rc=$?
  if [[ $rc == 1 ]] && grep -qF -- "$2" log && [[ -z "$(ls -A out)" ]]; then
    ok "$1"
  else
    echo "exit code $rc, output directory: $(ls -A out)" >>log
    bad "$1"
  fi
}

good
if run && cmp -s want "$out" && [[ "$(ls -A out)" == routeviews.pfx2as ]] &&
  grep -qF "asn_table_sha256 = \"$table_sha\"" log; then
  ok "matching digests give the IPv4 lines and then the IPv6 lines, and nothing else"
else
  bad "matching digests give the IPv4 lines and then the IPv6 lines, and nothing else"
fi
if run && cmp -s want "$out"; then ok "a second run gives the same file"; else bad "a second run gives the same file"; fi

manifest "file://$tmp/v4.gz" "$wrong" "$v6_sha" "$table_sha" 4096
refused "a wrong IPv4 archive is refused" "SHA256 MISMATCH ipv4 archive: expected $wrong got $v4_sha"

manifest "file://$tmp/v4.gz" "$v4_sha" "$wrong" "$table_sha" 4096
refused "a wrong IPv6 archive is refused" "SHA256 MISMATCH ipv6 archive: expected $wrong got $v6_sha"

manifest "file://$tmp/v4.gz" "$v4_sha" "$v6_sha" "$wrong" 4096
refused "a wrong table is refused" "SHA256 MISMATCH table: expected $wrong got $table_sha"

# The digest is checked before gzip reads the file: no gzip error is told.
echo "not gzip" >plain.gz
manifest "file://$tmp/plain.gz" "$v4_sha" "$v6_sha" "$table_sha" 4096
refused "an archive is hashed before it is decompressed" "SHA256 MISMATCH ipv4 archive"
if grep -qi "gzip\|DECOMPRESS" log; then bad "no decompression after a mismatch"; else ok "no decompression after a mismatch"; fi

manifest "file://$tmp/plain.gz" "$(digest plain.gz)" "$v6_sha" "$table_sha" 4096
refused "a pinned archive that is no gzip is refused" "DECOMPRESS FAILED ipv4"

manifest "file://$tmp/v4.gz" "$v4_sha" "$v6_sha" "$table_sha" 60
refused "a table over max_bytes is refused" "over 60 bytes"

manifest "file://$tmp/none.gz" "$v4_sha" "$v6_sha" "$table_sha" 4096
refused "a failed download is refused" "DOWNLOAD FAILED ipv4"

manifest "http://example.invalid/v4.gz" "$v4_sha" "$v6_sha" "$table_sha" 4096
refused "an http URL is refused" "ipv4: url"

manifest "file://$tmp/v4.gz" "abc" "$v6_sha" "$table_sha" 4096
refused "a short sha256 is refused" "ipv4: sha256"

good
files=0 refused "a file URL needs the test mode" "ipv4: url"

rm manifest.toml
refused "a missing manifest is refused" "manifest.toml"

echo "$passed passed, $failed failed"
[[ $failed == 0 ]]

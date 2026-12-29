#!/usr/bin/env bash
# Fail if a write transaction of the store env can commit without its stamp row (#130, #295).
#
# Every write transaction of the env commits through store_schema::txn::commit, which writes
# the head/finalized stamp row in the same transaction (crates/bn/store-schema/src/txn.rs); the
# writer's open commits through txn::commit_open, which applies the same no-stamp rules. The
# type system already keeps a raw commit out of other crates (store_schema::txn::RwTxn has no
# commit of its own); this check also finds one, or that open path used elsewhere, in source:
#   - Files: every *.rs under crates/{common,bn,tools}/*/src and bin/*/src, except
#     crates/bn/store-schema/src/txn.rs, the one place that commits raw (and defines commit_open).
#     crates/vc is not scanned: those crates call .commit() on SQLite and signer types.
#     crates/bn/store-schema, crates/bn/cl-chain-columns and crates/bn/cl-chain, the crates that write
#     the env, must exist: the check never passes vacuously.
#   - Each file is matched as a whole, so a call split across lines (`txn\n.commit()`,
#     `txn.commit\n()`, `txn.\ncommit()`, `Transaction::\ncommit(txn)`) is one call; the line
#     reported is the one the name (`commit`, `as`, `type`) is on.
#   - A raw commit is a hit:
#       a method call `.commit(`, also with generic arguments: `.commit::<>(`;
#       a path to `commit` other than `txn::commit`: `RwTxn::commit(`, `Transaction::commit(`,
#         `libmdbx::Transaction::commit(`, `Transaction::<RW, NoWriteMap>::commit(` (any
#         `<path>::commit` or `<...>::commit`, called or passed as a value);
#       `commit_and_rebind_open_dbs`, as a method or a path.
#     Spaces and newlines are allowed around `.`, `::` and before `(`. A read-only txn needs no
#     commit, so the rule does not tell the two apart. `txn::commit(` (also
#     `crate::txn::commit(`, `store_schema::txn::commit(`) is not a hit.
#   - A commit under another name is a hit: `commit as <name>` (a `use` that renames it, also
#     in a `{...}` group), `as commit`, `as txn` and `type txn` (a `txn` that is not
#     store-schema's module, whose `txn::commit(raw)` would read as the stamped commit).
#   - `commit_open` is a hit anywhere (called, imported with `use`, or named) unless the file is
#     exactly crates/bn/store-schema/src/env.rs: its one caller is env::open_writer_with.
#   - Not an env txn: a `.commit(` or `<path>::commit` of another type (cl-verify-cache's
#     StagedSnapshot) is not a hit when its line, the one `commit` is on, ends with the comment
#     `// stamped-commits: not an env txn (<type>)`, naming a type listed in `not_env_types`
#     below. Nothing else is exempted by it, and a type that is not listed exempts nothing.
#   - Skipped: comments (`//` to the end of the line, `/* */` nested or not), each read as a
#     space, and test modules: from a `#[cfg(test)]` line directly followed by `mod tests {` (or
#     `pub(crate) mod tests {`) to the `}` that closes it, wherever that is. Nothing else is
#     exempt, a `#[cfg(test)]` helper fn outside the tests module included.
#   - A raw identifier is its name: `r#commit` is `commit`. String and char literals hold no
#     comment and no brace, but their text is matched like code (a hit too many, never one too few).
#   - A letter outside ASCII is part of its identifier: `μtxn::commit(` is a hit.
#   - The start of a file is read as rustc reads it: without a byte order mark and without a
#     shebang line, which holds no code and opens no comment or string.
#
# Usage: scripts/check-stamped-commits.sh [repo-root]   (default: this repo)
# Exit: 0 clean, 1 a hit (listed as file:line) or a missing directory.
# Works on bash 3.2.
set -euo pipefail
root=${1:-"$(cd "$(dirname "$0")/.." && pwd)"}
cd "$root"
writers="crates/bn/store-schema/src crates/bn/cl-chain-columns/src crates/bn/cl-chain/src"
allowed=crates/bn/store-schema/src/txn.rs
open_caller=crates/bn/store-schema/src/env.rs
# The types whose `commit` is not an env txn's: the only ones the marker may name.
not_env_types="Seen StagedSnapshot"

for dir in $writers; do
  if [[ ! -d $dir ]]; then
    echo "ERROR: $dir not found under $root"
    exit 1
  fi
done
files=()
crates=0
# crates/vc stays out: its .commit() calls are SQLite and signer types, not the store env.
for dir in crates/common/*/src crates/bn/*/src crates/tools/*/src bin/*/src; do
  [[ -d $dir ]] || continue
  crates=$((crates + 1))
  while IFS= read -r file; do
    [[ $file == "$allowed" ]] || files+=("$file")
  done < <(find "$dir" -type f -name '*.rs' | LC_ALL=C sort)
done
if ((${#files[@]} == 0)); then
  echo "ERROR: no Rust files under crates/{common,bn,tools}/*/src or bin/*/src"
  exit 1
fi

# Each file's text is its lines, each padded with a space at both ends ("not an identifier
# character" then also matches at a line's start and end, with no `^`/`$` inside groups, which
# not every awk takes) and joined by newlines. Skipped lines stay as empty lines, so the line of
# a match is one more than the newlines before it. \047 is a single quote. LC_ALL=C: bytes, in
# every awk.
hits=$(LC_ALL=C awk -v open_caller="$open_caller" -v not_env_types="$not_env_types" '
  BEGIN {
    split(not_env_types, names, " ")
    for (i in names) not_env[names[i]] = 1
    # A char literal; a quote that starts none is a lifetime.
    char_literal = "^\047(\\\\.[^\047]*|[^\\\\\047]|[\200-\377]+)\047"
    # The spaces of Rust that are not ASCII: U+0085, U+200E, U+200F, U+2028, U+2029.
    wide_space = "\302\205|\342\200[\216\217\250\251]"
    # An identifier character, and any other one: every byte above 127 is an identifier character
    # (the non-ASCII spaces are blanked first).
    id = "[A-Za-z0-9_\200-\377]"
    no_id = "[^A-Za-z0-9_\200-\377]"
    lifetime = "^\047(r#)?" id "+"
    suffix = "^" id "+"
    # What ends the code before a raw string, once its raw identifiers are taken out.
    raw_prefix = no_id "[bc]?r#*$"
    raw_ident = no_id "r#" id "+"
  }
  # `s`, code without literals or comments, with each raw identifier as its name.
  function plain(s) {
    s = " " s
    while (match(s, no_id "r#[A-Za-z_\200-\377]")) s = substr(s, 1, RSTART) substr(s, RSTART + 3)
    return substr(s, 2)
  }
  # Whether the quote after the code `s` opens a raw string. Raw identifiers are taken out left to
  # right, as rustc reads them: r#r#r is r#r, # and the prefix r, but r#r#r#r ends in r#r.
  function opens_raw(s) {
    s = " " s
    while (match(s, raw_ident)) s = substr(s, 1, RSTART) "_" substr(s, RSTART + RLENGTH)
    return match(s, raw_prefix)
  }
  # Whether line 1 is a shebang, by the rule of rustc (rustc_lexer::strip_shebang): it starts with
  # `#!`, and the next token, which can be on a later line, is not the `[` of an inner attribute.
  # A doc comment is a token; other comments (`////` and `/***` too) and spaces are none.
  function shebang(   s, k, deep) {
    if (substr(orig[1], 1, 2) != "#!") return 0
    deep = 0
    for (k = 1; k <= n; k++) {
      # The space at the end: a comment mark there is still followed by a character.
      s = substr(orig[k], k == 1 ? 3 : 1) " "
      gsub(wide_space, " ", s)
      while (s != "") {
        if (deep) {
          if (!match(s, /\/\*|\*\//)) break
          deep += (substr(s, RSTART, 2) == "/*") ? 1 : -1
          s = substr(s, RSTART + 2)
          continue
        }
        sub(/^[[:space:]]+/, "", s)
        if (s == "" || match(s, "^//([^/!]|//)")) break
        if (!match(s, "^/[*]([^*!]|[*][*/])")) return substr(s, 1, 1) != "["
        deep = 1
        s = substr(s, 3)
      }
    }
    return 1
  }
  # The code of the line `s`: comments as spaces, raw identifiers as names, nothing up to the
  # brace that closes a skipped test module. Sets `note` to the line comment. Carried from line to
  # line: `block` (depth of block comments), `str` (inside a string; `raw`: a raw one, which ends
  # at `quote`), `depth` (of braces). A lifetime, and a literal with its suffix, are taken whole:
  # an r that ends one is not the prefix of the string after it.
  function lex(s,   out, seg, c, at, len) {
    out = note = ""
    gsub(wide_space, " ", s)
    while (s != "") {
      if (block) {
        if (!match(s, /\/\*|\*\//)) break
        block += (substr(s, RSTART, 2) == "/*") ? 1 : -1
        s = substr(s, RSTART + 2)
        continue
      }
      if (str) {
        at = raw ? index(s, quote) : match(s, /\\.|"/)
        if (!at) { out = out s; break }
        len = at - 1 + (raw ? length(quote) : RLENGTH)
        if (substr(s, at, 1) == "\"") {
          str = 0
          if (match(substr(s, len + 1), suffix)) len += RLENGTH
        }
        out = out substr(s, 1, len)
        s = substr(s, len + 1)
        continue
      }
      at = match(s, "[\"\047/{}]")
      seg = at ? substr(s, 1, at - 1) : s
      out = out plain(seg)
      if (!at) break
      s = substr(s, at)
      c = substr(s, 1, 1)
      len = 1
      if (substr(s, 1, 2) == "//") { note = s; break }
      if (substr(s, 1, 2) == "/*") {
        block = 1
        out = out " "
        s = substr(s, 3)
        continue
      }
      if (c == "\"") {
        str = 1
        raw = opens_raw(seg)
        sub(/.*r/, "", seg)
        quote = "\"" seg
      } else if (c == "\047") {
        if (match(s, char_literal)) {
          len = RLENGTH
          if (match(substr(s, len + 1), suffix)) len += RLENGTH
        } else if (match(s, lifetime)) {
          len = RLENGTH
        }
      } else if (c == "{") {
        depth++
      } else if (c == "}") {
        depth--
      }
      out = out substr(s, 1, len)
      s = substr(s, len + 1)
      if (skip && c == "}" && depth == outside) { skip = 0; out = "" }
    }
    return out
  }
  # The line of position `pos` of the text.
  function line_of(pos,   head) {
    head = substr(text, 1, pos - 1)
    return gsub(/\n/, "", head) + 1
  }
  # Marks the line of every match of `re` in `t` (same length as the text): the line of the
  # first letter of the match. A line with the not-an-env-txn marker is left out if `markable`.
  function find(t, re, markable,   off, start, len, k) {
    off = 0
    while (match(t, re)) {
      start = RSTART
      len = RLENGTH
      match(substr(t, start, len), /[A-Za-z]/)
      k = line_of(off + start + RSTART - 1)
      if (!(markable && marked[k])) hit[k] = 1
      off += start
      t = substr(t, start + 1)
    }
  }
  # `t` with every match of `re` (one identifier character each side) blanked, newlines kept.
  function blank(t, re,   out, seg) {
    out = ""
    while (match(t, re)) {
      seg = substr(t, RSTART + 1, RLENGTH - 2)
      gsub(/[^\n]/, " ", seg)
      out = out substr(t, 1, RSTART) seg
      t = substr(t, RSTART + RLENGTH - 1)
    }
    return out t
  }
  # Adds line `k`, whose source is `s`, to the text.
  function add(k, s,   in_str, code) {
    in_str = str
    code = lex(s)
    if (match(note, /\/\/[[:space:]]*stamped-commits:[[:space:]]*not an env txn[[:space:]]*\([A-Za-z0-9_]+\)[[:space:]]*$/)) {
      gsub(/.*\(|\).*/, "", note)
      if (note in not_env) marked[k] = 1
    }
    if (in_str) {
      prev = ""
    } else {
      if (!skip && prev ~ /^[[:space:]]*#\[cfg\(test\)\][[:space:]]*$/ &&
          code ~ /^[[:space:]]*(pub(\(crate\))?[[:space:]]+)?mod tests[[:space:]]*\{[[:space:]]*$/) {
        skip = 1
        outside = depth - 1
      }
      prev = code
    }
    text = text " " (skip ? "" : code) " \n"
  }
  # Prints the hits of `file`, whose `n` lines are in `orig`.
  function scan(   t, k) {
    text = prev = ""
    skip = str = block = depth = 0
    split("", hit); split("", marked)
    for (k = 1; k <= n; k++) add(k, (k == 1 && shebang()) ? "" : orig[k])
    find(text, no_id "commit_and_rebind_open_dbs" no_id, 0)
    if (file != open_caller) find(text, no_id "commit_open" no_id, 0)
    find(text, no_id "commit[[:space:]]+as" no_id, 0)
    find(text, no_id "as[[:space:]]+(commit|txn)" no_id, 0)
    find(text, no_id "type[[:space:]]+txn" no_id, 0)
    # txn::commit is the stamped commit: blanked before looking for a path to commit.
    t = blank(text, no_id "txn[[:space:]]*::[[:space:]]*commit" no_id)
    find(t, "\\.[[:space:]]*commit[[:space:]]*(\\(|::)", 1)
    find(t, "::[[:space:]]*commit" no_id, 1)
    for (k = 1; k <= n; k++) if (k in hit) print file ":" k ": " orig[k]
  }
  FNR == 1 {
    if (NR > 1) scan()
    file = FILENAME; n = 0
    split("", orig)
    # rustc drops a byte order mark at the start of a file.
    sub(/^\357\273\277/, "")
  }
  { orig[++n] = $0 }
  END { if (NR > 0) scan() }
' "${files[@]}")

if [[ -n $hits ]]; then
  echo "ERROR: a raw commit of a write transaction, a commit under another name, or" \
    "txn::commit_open outside $open_caller; commit through store_schema::txn::commit" \
    "(Update::New or Update::Carry), which writes the stamp row (the commit of a type that is" \
    "not an env txn: see not_env_types in scripts/check-stamped-commits.sh):"
  printf '%s\n' "$hits"
  exit 1
fi
echo "stamped commits OK (${#files[@]} files in $crates crates; only $allowed commits a write" \
  "transaction, only $open_caller calls txn::commit_open)"

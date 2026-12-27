#!/usr/bin/env bash
# Tests for scripts/check-stamped-commits.sh.
# Run: bash scripts/tests/check-stamped-commits.test.sh
# Each case is a fixture tree standing in for the repo; one case runs the real repo.
# Works on bash 3.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../check-stamped-commits.sh"
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

passed=0 failed=0

# fixture <name>: a tree with clean store-schema, cl-chain-columns and cl-chain sources. txn.rs
# commits raw (the one allowed place) and every test module commits raw too.
fixture() {
  local root="$tmp/$1"
  mkdir -p "$root/crates/bn/store-schema/src" "$root/crates/bn/cl-chain-columns/src" \
    "$root/crates/bn/cl-chain/src"
  cat > "$root/crates/bn/store-schema/src/txn.rs" <<'RS'
pub fn commit(txn: RwTxn<'_>, update: Update) -> Result<()> {
    txn.commit()?;
    Ok(())
}
RS
  cat > "$root/crates/bn/store-schema/src/env.rs" <<'RS'
/// Commits through `txn::commit`, never `txn.commit()` itself.
pub fn open() -> Result<()> {
    let txn = env.begin_rw_txn()?;
    txn::commit(txn, Update::Carry)?;
    store_schema::txn::commit(txn, Update::Carry)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    fn put() {
        let txn = env.begin_rw_txn().unwrap();
        txn.commit().unwrap();
    }

    mod nested {
        fn raw() {
            txn.commit().unwrap();
        }
    }
}
RS
  cat > "$root/crates/bn/cl-chain-columns/src/writer.rs" <<'RS'
fn write_txn() -> Result<()> {
    // A raw txn.commit() here would skip the stamp.
    let stamp = store_schema::txn::commit(txn, Update::Carry)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    fn raw() {
        txn.commit().unwrap();
    }
}
RS
  cat > "$root/crates/bn/cl-chain/src/import.rs" <<'RS'
/// A block's rows and its new stamp in one txn.
fn import(txn: RwTxn<'_>, stamp: Stamp) -> Result<()> {
    store_schema::txn::commit(txn, Update::New(stamp))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    fn raw() {
        txn.commit().unwrap();
    }
}
RS
  echo "$root"
}

# check <expect: pass|fail> <description> <root> [text the output must contain]
check() {
  local expect=$1 desc=$2 root=$3 want=${4:-} rc=0 out ok=0
  out=$(bash "$script" "$root" 2>&1) || rc=$?
  if { [[ $expect == pass ]] && ((rc == 0)); } || { [[ $expect == fail ]] && ((rc != 0)); }; then ok=1; fi
  if ((ok)) && [[ -n $want ]] && ! grep -qF -- "$want" <<<"$out"; then ok=0; fi
  if ((ok)); then
    passed=$((passed + 1)); echo "ok   - $desc"
  else
    failed=$((failed + 1)); echo "FAIL - $desc (exit $rc)"; printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

root=$(fixture clean)
check pass "txn.rs, txn::commit calls, comments and test modules" "$root" "stamped commits OK"

root=$(fixture columns)
printf 'fn prune() {\n    txn.commit()?;\n}\n' >> "$root/crates/bn/cl-chain-columns/src/writer.rs"
check fail "a raw commit in cl-chain-columns" "$root" "crates/bn/cl-chain-columns/src/writer.rs:14:"

root=$(fixture schema)
printf 'fn upgrade() {\n    txn.commit().map_err(Error::from)?;\n}\n' > "$root/crates/bn/store-schema/src/version.rs"
check fail "a raw commit in store-schema outside txn.rs" "$root" "crates/bn/store-schema/src/version.rs:2:"

root=$(fixture ufcs)
printf 'fn f() {\n    libmdbx::Transaction::commit(txn)?;\n}\n' > "$root/crates/bn/cl-chain-columns/src/reader.rs"
check fail "Transaction::commit(txn)" "$root" "reader.rs:2:"

root=$(fixture chained)
printf 'fn f() {\n    txn\n        .commit ()?;\n}\n' > "$root/crates/bn/cl-chain-columns/src/sched.rs"
check fail "a method chain across lines, a space before (" "$root" "sched.rs:3:"

root=$(fixture helper)
printf '#[cfg(test)]\npub(crate) fn make_legacy() {\n    txn.commit().unwrap();\n}\n' \
  > "$root/crates/bn/cl-chain-columns/src/lib.rs"
check fail "a #[cfg(test)] helper outside the tests module" "$root" "lib.rs:3:"

root=$(fixture after)
printf 'fn after_the_tests() {\n    txn.commit()?;\n}\n' >> "$root/crates/bn/store-schema/src/env.rs"
check fail "production code after the tests module" "$root" "env.rs:23:"

root=$(fixture nested)
mkdir -p "$root/crates/bn/cl-chain-columns/src/sub"
printf 'fn f() {\n    txn.commit()?;\n}\n' > "$root/crates/bn/cl-chain-columns/src/sub/deep.rs"
check fail "a file in a subdirectory" "$root" "src/sub/deep.rs:2:"

root=$(fixture missing)
rm -rf "$root/crates/bn/cl-chain-columns"
check fail "a missing crate directory (never vacuous)" "$root" "not found"

# Other spellings of a raw commit (#295).
root=$(fixture rwtxn)
printf 'fn upgrade() {\n    RwTxn::commit(txn)?;\n}\n' > "$root/crates/bn/store-schema/src/version.rs"
check fail "RwTxn::commit(txn) through the alias" "$root" "crates/bn/store-schema/src/version.rs:2:"

root=$(fixture turbofish)
printf 'fn f() {\n    Transaction::<RW, NoWriteMap>::commit(txn)?;\n}\n' \
  > "$root/crates/bn/store-schema/src/stamp.rs"
check fail "Transaction::<RW, NoWriteMap>::commit(txn)" "$root" "crates/bn/store-schema/src/stamp.rs:2:"

root=$(fixture rebind)
printf 'fn f() {\n    let (_, dbs) = txn.commit_and_rebind_open_dbs()?;\n}\n' \
  > "$root/crates/bn/store-schema/src/blocks.rs"
check fail "txn.commit_and_rebind_open_dbs()" "$root" "crates/bn/store-schema/src/blocks.rs:2:"

# cl-chain writes the env too (block import): its sources are scanned (#295).
root=$(fixture chain)
printf 'fn persist() {\n    txn.commit()?;\n}\n' > "$root/crates/bn/cl-chain/src/persist.rs"
check fail "a raw commit in cl-chain" "$root" "crates/bn/cl-chain/src/persist.rs:2:"

root=$(fixture chain_missing)
rm -rf "$root/crates/bn/cl-chain"
check fail "a missing crates/bn/cl-chain directory (never vacuous)" "$root" "not found"

# txn::commit_open, the writer open's commit without a stamp row of its own, is called only
# from crates/bn/store-schema/src/env.rs (#295).
root=$(fixture open_env)
cat > "$root/crates/bn/store-schema/src/env.rs" <<'RS'
/// The open's txn commits through `txn::commit_open`: no stamp row of its own.
pub fn open_writer_with() -> Result<()> {
    let txn = env.begin_rw_txn()?;
    txn::commit_open(txn)?;
    crate::txn::commit_open (txn)?;
    Ok(())
}
RS
check pass "txn::commit_open from store-schema's env.rs" "$root" "stamped commits OK"

root=$(fixture open_blocks)
printf 'fn put() -> Result<()> {\n    txn::commit_open(txn)?;\n    Ok(())\n}\n' \
  > "$root/crates/bn/store-schema/src/blocks.rs"
check fail "txn::commit_open in store-schema's blocks.rs" "$root" \
  "crates/bn/store-schema/src/blocks.rs:2:"

root=$(fixture open_columns)
printf 'fn open() {\n    store_schema::txn::commit_open (txn)?;\n}\n' \
  >> "$root/crates/bn/cl-chain-columns/src/writer.rs"
check fail "txn::commit_open in cl-chain-columns" "$root" \
  "crates/bn/cl-chain-columns/src/writer.rs:14:"

root=$(fixture open_chain_env)
printf 'fn open() {\n    store_schema::txn::commit_open(txn)?;\n}\n' \
  > "$root/crates/bn/cl-chain/src/env.rs"
check fail "txn::commit_open in an env.rs that is not store-schema's" "$root" \
  "crates/bn/cl-chain/src/env.rs:2:"

root=$(fixture open_use)
printf 'use crate::txn::commit_open;\n\nfn upgrade() {\n    commit_open(txn)?;\n}\n' \
  > "$root/crates/bn/store-schema/src/version.rs"
check fail "commit_open imported, then called bare" "$root" "crates/bn/store-schema/src/version.rs:4:"

# Test modules and comments stay exempt from every spelling above.
root=$(fixture test_modules)
cat > "$root/crates/bn/store-schema/src/blocks.rs" <<'RS'
// Not txn::commit_open(txn) nor RwTxn::commit(txn): blocks commit with their stamp.
pub fn put() {}

#[cfg(test)]
pub(crate) mod tests {
    fn raw() {
        RwTxn::commit(txn).unwrap();
        Transaction::<RW, NoWriteMap>::commit(txn).unwrap();
        txn.commit_and_rebind_open_dbs().unwrap();
        crate::txn::commit_open(txn).unwrap();
    }
}
RS
cat > "$root/crates/bn/cl-chain/src/persist.rs" <<'RS'
pub fn persist() {}

#[cfg(test)]
mod tests {
    fn raw() {
        txn.commit().unwrap();
        RwTxn::commit(txn).unwrap();
        store_schema::txn::commit_open(txn).unwrap();
    }
}
RS
check pass "every spelling inside test modules and comments" "$root" "stamped commits OK"

# A call split across lines is one call: the file is matched as a whole, the line reported is
# the one `commit` is on.
root=$(fixture split_paren)
printf 'fn f() {\n    txn.commit\n        ()?;\n}\n' > "$root/crates/bn/cl-chain/src/split.rs"
check fail "txn.commit, then ( on the next line" "$root" "crates/bn/cl-chain/src/split.rs:2:"

root=$(fixture split_dot)
printf 'fn f() {\n    txn.\n        commit()?;\n}\n' > "$root/crates/bn/cl-chain/src/split.rs"
check fail "txn., then commit() on the next line" "$root" "crates/bn/cl-chain/src/split.rs:3:"

root=$(fixture split_args)
printf 'fn f() {\n    let ok = txn.commit(\n    )?;\n}\n' > "$root/crates/bn/cl-chain/src/split.rs"
check fail "txn.commit(, then ) on the next line" "$root" "crates/bn/cl-chain/src/split.rs:2:"

root=$(fixture split_path)
printf 'fn f() {\n    Transaction::\n        commit(txn)?;\n}\n' > "$root/crates/bn/cl-chain/src/split.rs"
check fail "Transaction::, then commit(txn) on the next line" "$root" \
  "crates/bn/cl-chain/src/split.rs:3:"

root=$(fixture split_comment)
printf 'fn f() {\n    txn\n        // the stamp is written elsewhere\n        .commit()?;\n}\n' \
  > "$root/crates/bn/cl-chain/src/split.rs"
check fail "a comment line inside the split call" "$root" "crates/bn/cl-chain/src/split.rs:4:"

root=$(fixture split_open)
printf 'fn f() {\n    store_schema::txn::\n        commit_open(txn)?;\n}\n' \
  > "$root/crates/bn/cl-chain/src/split.rs"
check fail "txn::, then commit_open on the next line" "$root" "crates/bn/cl-chain/src/split.rs:3:"

root=$(fixture split_stamped)
cat > "$root/crates/bn/cl-chain/src/split.rs" <<'RS'
fn f() {
    store_schema::txn
        ::commit(txn, Update::Carry)?;
    crate::txn::
        commit(txn, Update::Carry)?;
}
RS
check pass "txn::commit split across lines is still the stamped commit" "$root" \
  "stamped commits OK"

# A commit under another name: renamed on import, or a `txn` that is not store-schema's, whose
# `txn::commit` would read as the stamped one.
root=$(fixture alias_use)
printf 'use store_schema::txn::commit as c;\n\nfn f() {\n    c(raw)?;\n}\n' \
  > "$root/crates/bn/cl-chain/src/alias.rs"
check fail "use ...::txn::commit as c, then c(raw)" "$root" "crates/bn/cl-chain/src/alias.rs:1:"

root=$(fixture alias_group)
printf 'use store_schema::txn::{\n    commit as stamped,\n    Update,\n};\n' \
  > "$root/crates/bn/cl-chain/src/alias.rs"
check fail "commit renamed inside a use group" "$root" "crates/bn/cl-chain/src/alias.rs:2:"

root=$(fixture alias_to_commit)
printf 'use crate::raw::finish as commit;\n' > "$root/crates/bn/cl-chain-columns/src/alias.rs"
check fail "something else renamed to commit" "$root" \
  "crates/bn/cl-chain-columns/src/alias.rs:1:"

root=$(fixture alias_txn)
printf 'use libmdbx::Transaction as txn;\n\nfn f(raw: Raw) {\n    txn::commit(raw)?;\n}\n' \
  > "$root/crates/bn/cl-chain/src/alias.rs"
check fail "txn::commit(raw) with txn a libmdbx alias" "$root" "crates/bn/cl-chain/src/alias.rs:1:"

root=$(fixture alias_type)
printf "type txn<'e> = Transaction<'e, RW, NoWriteMap>;\n\nfn f(raw: Raw) {\n    txn::commit(raw)?;\n}\n" \
  > "$root/crates/bn/store-schema/src/stamp.rs"
check fail "txn::commit(raw) with txn a type alias" "$root" "crates/bn/store-schema/src/stamp.rs:1:"

# Every crate under crates/{common,bn,tools} and bin/ is scanned, not only the env writers.
# crates/vc is not: those crates call .commit() on SQLite and signer types.
root=$(fixture other_crate)
mkdir -p "$root/crates/tools/devnet-probe/src"
printf 'fn serve() {\n    txn.commit()?;\n}\n' > "$root/crates/tools/devnet-probe/src/serve.rs"
check fail "a raw commit in a crate outside the env writers" "$root" \
  "crates/tools/devnet-probe/src/serve.rs:2:"

root=$(fixture new_crate)
mkdir -p "$root/crates/bn/brand-new/src/deep"
printf 'fn f() {\n    libmdbx::Transaction::commit(txn)?;\n}\n' \
  > "$root/crates/bn/brand-new/src/deep/mod.rs"
check fail "a raw commit in a crate added later" "$root" "crates/bn/brand-new/src/deep/mod.rs:2:"

# A commit that is not of an env txn (another type's method) says so on its line.
root=$(fixture not_env)
mkdir -p "$root/crates/bn/cl-verify-cache/src"
printf 'pub fn save() -> io::Result<()> {\n    stage()?.commit() // stamped-commits: not an env txn (StagedSnapshot)\n}\n' \
  > "$root/crates/bn/cl-verify-cache/src/persist.rs"
printf 'fn f() {\n    self.commit(key) // stamped-commits: not an env txn (Seen)\n}\n' \
  > "$root/crates/bn/cl-verify-cache/src/seen.rs"
check pass "a commit marked as not an env txn, with its listed type" "$root" "stamped commits OK"

root=$(fixture not_env_bare)
mkdir -p "$root/crates/bn/cl-verify-cache/src"
printf 'pub fn save() -> io::Result<()> {\n    stage()?.commit() // stamped-commits: not an env txn\n}\n' \
  > "$root/crates/bn/cl-verify-cache/src/persist.rs"
check fail "the marker without the type it names" "$root" \
  "crates/bn/cl-verify-cache/src/persist.rs:2:"

root=$(fixture not_env_above)
mkdir -p "$root/crates/bn/cl-verify-cache/src"
printf 'pub fn save() -> io::Result<()> {\n    // stamped-commits: not an env txn (StagedSnapshot)\n    stage()?.commit()\n}\n' \
  > "$root/crates/bn/cl-verify-cache/src/persist.rs"
check fail "the marker on the line above does not count" "$root" \
  "crates/bn/cl-verify-cache/src/persist.rs:3:"

root=$(fixture not_env_unlisted)
printf 'fn f() {\n    raw.commit().unwrap(); // stamped-commits: not an env txn (RwTxn)\n}\n' \
  > "$root/crates/bn/cl-chain/src/marked.rs"
check fail "the marker with a type that is not listed" "$root" "crates/bn/cl-chain/src/marked.rs:2:"

root=$(fixture not_env_string)
cat > "$root/crates/bn/cl-chain/src/marked.rs" <<'RS'
fn f() {
    raw.commit().expect("
    "); raw.commit().expect(" // stamped-commits: not an env txn (Seen)
    ");
}
RS
check fail "the marker inside a string is no comment" "$root" "crates/bn/cl-chain/src/marked.rs:3:"

# spelling <name> <line of the hit> <description>: the source on stdin, in cl-chain, is a hit there.
spelling() {
  local root
  root=$(fixture "$1")
  cat > "$root/crates/bn/cl-chain/src/spelling.rs"
  check fail "$3" "$root" "crates/bn/cl-chain/src/spelling.rs:$2:"
}

# Raw identifiers and comments between the tokens of a call (#1429).
spelling raw_method 2 "raw.r#commit()" <<'RS'
fn f() {
    raw.r#commit().unwrap();
}
RS
spelling raw_path 2 "Transaction::r#commit(raw)" <<'RS'
fn f() {
    Transaction::r#commit(raw).unwrap();
}
RS
spelling raw_alias 1 "a libmdbx alias r#txn" <<'RS'
use libmdbx::Transaction as r#txn;
fn f() { txn::commit(raw).unwrap(); }
RS
spelling block_comment 2 "raw./* c */commit()" <<'RS'
fn f() {
    raw./* c */commit().unwrap();
}
RS
spelling block_nested 2 "a nested block comment before commit()" <<'RS'
fn f() {
    raw./* a /* b */ c */commit().unwrap();
}
RS
spelling block_lines 4 "a block comment over several lines before commit()" <<'RS'
fn f() {
    raw./* a
        /* b */ "
        c */commit().unwrap();
}
RS
spelling block_paren 2 "raw.commit /* x */ ()" <<'RS'
fn f() {
    raw.commit /* x */ ().unwrap();
}
RS
spelling line_comment 3 "raw. // c, then commit() on the next line" <<'RS'
fn f() {
    raw. // c
        commit().unwrap();
}
RS
spelling comment_alias_group 1 "Transaction as /* c */ txn in a use group" <<'RS'
use libmdbx::{Transaction as /* c */ txn};
fn f() { txn::commit(raw).unwrap(); }
RS
spelling comment_alias 1 "Transaction as /* x */ txn" <<'RS'
use libmdbx::Transaction as /* x */ txn;
fn f() { txn::commit(raw).unwrap(); }
RS

# Generic arguments, even none, between the method name and its ( (#1429).
spelling method_turbofish 2 "raw.commit::<>()" <<'RS'
fn f() {
    raw.commit::<>().unwrap();
}
RS
spelling method_turbofish_raw 2 "raw.r#commit::<T>()" <<'RS'
fn f() {
    raw.r#commit::<T>().unwrap();
}
RS
spelling method_turbofish_spaces 2 "raw . commit /* c */ :: <T> ()" <<'RS'
fn f() {
    raw . commit /* c */ :: <T> ().unwrap();
}
RS
spelling method_turbofish_lines 3 "raw., commit, then ::<> () on the next lines" <<'RS'
fn f() {
    raw.
        commit // c
        ::<>
        ().unwrap();
}
RS

root=$(fixture turbofish_stamped)
cat > "$root/crates/bn/cl-chain/src/turbofish.rs" <<'RS'
fn f() {
    store_schema::txn::commit::<Carry>(txn, Update::Carry)?;
    crate::txn::r#commit
        ::<>(txn, Update::Carry)?;
    self.commit_count::<u8>();
}
RS
check pass "txn::commit::<...>( is still the stamped commit" "$root" "stamped commits OK"

# A test module ends at the brace that closes it, wherever that brace is (#1429).
spelling close_indented 6 "code after a tests module whose } is indented" <<'RS'
#[cfg(test)]
mod tests {
    fn t(){}
    }

fn f(){ raw.commit().unwrap(); }
RS
spelling mod_indented 6 "code after a tests module indented more than its }" <<'RS'
#[cfg(test)]
    mod tests {
    fn t(){}
}

fn f(){ raw.commit().unwrap(); }
RS
spelling close_same_line 4 "code on the line of the } that closes the tests module" <<'RS'
#[cfg(test)]
mod tests {
    fn t(){}
} fn f(){ raw.commit().unwrap(); }
RS
spelling mod_commented 5 "a tests module inside a block comment skips nothing" <<'RS'
/*
#[cfg(test)]
mod tests {
*/
fn f(){ raw.commit().unwrap(); }
RS

root=$(fixture braces)
cat > "$root/crates/bn/cl-chain/src/braces.rs" <<'RS'
#[cfg(test)]
mod tests {
    // }
    /* } /* } */ } */
    const S: &str = "} \" } // \
        }";
    const R: &[u8] = br#"} " } \"#;
    const E: &str = r"}\";
    const C: [char; 5] = ['}', '"', '\'', '\u{7d}', 'é'];
    fn t<'a>(raw: Raw<'a>) { raw.commit().unwrap(); }
}
RS
check pass "a brace in a literal or a comment does not close the tests module" "$root" \
  "stamped commits OK"

# What looks like a comment inside a literal is none: the code after it is still scanned.
literal() {
  spelling "$1" 2 "a commit after $2" <<RS
fn f() {
    let x = $2; raw.commit().unwrap();
}
RS
}
literal lit_url '"https://x"'
literal lit_block '"/*"'
literal lit_escape '"\" /*"'
literal lit_raw 'r#"" /*"#'
literal lit_raw_plain 'r"/*\"'
literal lit_bytes 'b"/*"'
literal lit_raw_bytes 'br##""# /*"##'
literal lit_chars "['\"', '/', '\\'', '/']; let y = \"/*\""
literal lit_byte_char "b'\"'; let y = \"//\""
literal lit_utf8_char "['é','\"']; let y = \"//\""

# An r, br or cr right before a string that is the end of another token (a lifetime, a raw
# identifier, a literal's suffix) starts no raw string: \" does not end the string, so a `/*` or
# a `{` after it is text. not_raw <name> <tokens>: the tokens before such a string.
not_raw() {
  spelling "$1_block" 3 "a commit after $2\"\\\"/*\"" <<RS
pub fn f(raw: T) {
    let _ = stringify!($2"\"/*");
    raw.commit().unwrap();
    let _ = "*/\"";
}
RS
  spelling "$1_brace" 6 "a commit after a tests module with $2\"\\\"{\"" <<RS
#[cfg(test)]
mod tests {
    const _: &str = stringify!($2"\"{" "");
}
pub fn f(raw: T) {
    raw.commit().unwrap();
}
RS
}
not_raw life_r "'r"
not_raw life_br "'br"
not_raw life_cr "'cr"
not_raw life_raw "'r#r"
not_raw life_utf8 "'ér"
not_raw ident_r 'r#r'
not_raw ident_br 'r#br'
not_raw ident_cr 'r#cr'
not_raw suffix_str '""r'
not_raw suffix_str_br '""br'
not_raw suffix_raw_str 'r#""#r'
not_raw suffix_char "'x'r"
not_raw suffix_byte_char "b'x'cr"
not_raw suffix_utf8 '1ér'
spelling ident_hash_brace 6 "a commit after a tests module with r#r#\"\\\"{\"#" <<'RS'
#[cfg(test)]
mod tests {
    const _: &str = stringify!(r#r#"\"{"# "");
}
pub fn f(raw: T) {
    raw.commit().unwrap();
}
RS
# Raw identifiers are taken left to right: in a chain of r#, every second r is a raw identifier.
not_raw chain_r 'r#r#r#r'
not_raw chain_br 'r#r#r#br'
not_raw chain_cr 'r#br#r#cr'
not_raw chain_long 'r#r#r#r#r#r'
spelling chain_hash_brace 6 "a commit after a tests module with r#r#r#r#\"\\\"{\"#" <<'RS'
#[cfg(test)]
mod tests {
    const _: &str = stringify!(r#r#r#r#"\"{"# "");
}
pub fn f(raw: T) {
    raw.commit().unwrap();
}
RS

# is_raw <name> <a raw string that is \, with the tokens before it>: its quote is not escaped, so
# the /* in the next string is text.
is_raw() {
  spelling "$1" 3 "a commit after $2" <<RS
pub fn f(raw: T) {
    let _ = (stringify!($2), "/*");
    raw.commit().unwrap();
    let _ = ("*/", stringify!($2));
}
RS
}
is_raw raw_after_r 'r#r#r"\"'
is_raw raw_after_r_br 'r#r#br"\"'
is_raw raw_after_r_cr 'r#r#cr"\"'
is_raw raw_after_br 'r#br#r"\"'
is_raw raw_after_r_hash 'r#r#r#"\"#'
is_raw raw_after_r_hashes 'r#r#br##"\"##'
is_raw raw_after_hash '#r#r#r"\"'
is_raw raw_after_chain 'r#r#r#r#r"\"'
is_raw raw_after_chain_hash 'r#r#r#r#cr#"\"#'
is_raw raw_after_lifetime "'r#r#r\"\\\""

# After the same tokens, a real raw string is still one: its \ is text.
literal lit_after_suffix 'stringify!(""r#r"/*\")'
literal lit_after_number 'stringify!(1r#br"/*\")'
literal lit_after_lifetime "stringify!('r r\"/*\\\")"
literal lit_after_ident 'stringify!(r#r r#""/*\"#)'
literal lit_after_utf8_space "$(printf '\342\200\250')r\"/*\\\""

root=$(fixture comments)
cat > "$root/crates/bn/cl-chain/src/comments.rs" <<'RS'
/* raw.commit() /* raw.commit() */
   raw.commit() */
fn f() {
    done(); // not raw.commit()
    store_schema::r#txn::/* c */r#commit(txn, Update::Carry)?;
}
RS
check pass "a commit inside a comment, and txn::commit with comments and r#" "$root" \
  "stamped commits OK"

# A letter outside ASCII is part of the identifier: `μtxn` is not `txn`, `commité` not `commit`.
spelling utf8_use 2 "μtxn::commit(raw), an alias by use" <<'RS'
use libmdbx::Transaction as μtxn;
pub fn sneak(raw: T) { μtxn::commit(raw).unwrap(); }
RS
spelling utf8_type 2 "μtxn::commit(raw), an alias by type" <<'RS'
type μtxn<'e> = Transaction<'e, RW, NoWriteMap>;
pub fn sneak(raw: T) { μtxn :: commit(raw).unwrap(); }
RS
spelling utf8_raw 2 "r#μtxn::r#commit(raw)" <<'RS'
use libmdbx::Transaction as r#μtxn;
pub fn sneak(raw: T) { r#μtxn::r#commit(raw).unwrap(); }
RS

root=$(fixture utf8_other)
cat > "$root/crates/bn/cl-chain/src/other.rs" <<'RS'
type txné = u8;
type étype = u8;
fn f(x: u16) {
    écommit_open(x as txné);
    commit_opené(étype::commité(x));
    x.commité();
    écommit_and_rebind_open_dbs(x as commité);
}
RS
check pass "a longer name that has a letter outside ASCII next to commit or txn" "$root" \
  "stamped commits OK"

# rustc drops a byte order mark at the start of a file, then a shebang line: line 1, if it starts
# with `#!` and the next token, on any line, is not `[`. A doc comment is a token (#1429).
bom=$(printf '\357\273\277')
spelling shebang_block 3 "a shebang with /*" <<'RS'
#!/bin/sh /*
pub fn sneak(raw: T) {
    raw.commit().unwrap();
}
// */
RS
spelling shebang_quote 3 "a shebang with a quote" <<'RS'
#!/bin/sh "
const S: &str = "/*";
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling shebang_open 2 "a shebang that is a block comment never closed" <<'RS'
#!/*
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling shebang_comments 2 "a shebang with comments, then no [" <<'RS'
#! /* a /* b */ */ /**/ /*** c */ x[ /*
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling shebang_doc 2 "a shebang with a doc comment before [" <<'RS'
#!/** d */[ /*
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling shebang_doc_inner 2 "a shebang with an inner doc comment before [" <<'RS'
#!/*! d */[ /*
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling shebang_later 4 "a shebang told by a token on a later line" <<'RS'
#! /* a */ /*
// b */ "/*
/// c "/*
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling bom_raw 1 "a raw string right after a byte order mark" <<RS
${bom}r#""/*"#.len() + { raw.commit().unwrap(); 0 } + "*/".len()
RS
spelling bom_shebang 2 "a shebang with /* after a byte order mark" <<RS
${bom}#!/bin/sh /*
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS

# An inner attribute on line 1 is no shebang: what it opens on line 1 goes on. Each /* below is
# text, and would start a comment if line 1 were dropped.
spelling attr 3 "#![...] over two lines" <<'RS'
#![doc = "
/*"]
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling attr_bom 3 "#![...] after a byte order mark" <<RS
${bom}#![doc = "
/*"]
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling attr_comment 3 "#!/* c */[...]" <<'RS'
#!/* c */[doc = "
/*"]
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling attr_comments 3 "#! with every plain comment before [" <<'RS'
#! /* a /* b */ */ /**/ /*** c */ [doc = "
/*"]
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling attr_later 5 "#! with the [ on a later line" <<'RS'
#!/*
" */ // c
//// d

[doc = "/*"] pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS
spelling attr_utf8_space 3 "#! and [ with a space outside ASCII between" <<RS
#!$(printf '\342\200\250')[doc = "
/*"]
pub fn sneak(raw: T) { raw.commit().unwrap(); }
RS

root=$(fixture file_start)
printf '#!/bin/sh raw.commit()\npub fn f() {}\n' > "$root/crates/bn/cl-chain/src/shebang.rs"
printf '#![allow(dead_code)] /*\nraw.commit() */\npub fn f() {}\n' \
  > "$root/crates/bn/cl-chain/src/attr.rs"
printf '%s#[cfg(test)]\nmod tests {\n    fn t() { raw.commit().unwrap(); }\n}\n' "$bom" \
  > "$root/crates/bn/cl-chain/src/bom.rs"
check pass "a commit in a shebang, in a comment after #![...], in tests after a byte order mark" \
  "$root" "stamped commits OK"

root=$(fixture bin_commit)
mkdir -p "$root/bin/probe/src"
printf 'fn serve() {\n    txn.commit()?;\n}\n' > "$root/bin/probe/src/main.rs"
check fail "a raw commit in bin/" "$root" "bin/probe/src/main.rs:2:"

root=$(fixture vc_sqlite)
mkdir -p "$root/crates/vc/signer/src"
printf 'fn save(tx: &Transaction) {\n    tx.commit()?;\n}\n' \
  > "$root/crates/vc/signer/src/db.rs"
check pass "a commit in crates/vc is outside the scan" "$root" "stamped commits OK"

check pass "the real repo" "$repo" "stamped commits OK"

echo "passed $passed, failed $failed"
((failed == 0))

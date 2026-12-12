#!/usr/bin/env bash
# Compare migrated trees and files with the frozen eth-swarm commit.
#
# Usage: check-provenance.sh [<base>]
#
# The base defaults to origin/develop, then develop.
# The script reads Migrated-From trailers in <base>..HEAD.
# A trailer names a tree or one file. A file trailer compares that file only.
# It prints verbatim files, adapted files, new files, and the adapted line count.
# A binary file is verbatim when the bytes match, and adapted when they do not.
# A binary change does not add to the adapted line count.
# Exit 1 when adapted lines are above 1800, or when a file is not verbatim,
# adapted with a diff, or new.
# Exit 2 when the base or a trailer is not valid.
# When refs/esm/eth-swarm is absent, this script fetches the pinned commit.

set -euo pipefail
export LC_ALL=C

# shellcheck source=scripts/esm/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CAP=1800
verbatim=()
adapted=()
new_files=()
unclassified=()
adapted_lines=0
policy=0

usage() {
  echo "usage: $0 [<base>]" >&2
}

valid_source_path() {
  local path=$1
  [[ "$path" =~ ^(crates/[A-Za-z0-9][A-Za-z0-9._-]*|proto|testing|fuzz|ops|bench|\.github/workflows/[A-Za-z0-9][A-Za-z0-9._-]*)(/[A-Za-z0-9][A-Za-z0-9._-]*)*$ ]]
}

token_matches_pin() {
  local token=$1 pin=$2
  [[ ${#token} -ge 7 && "$pin" == "$token"* ]]
}

# Fill the caller's mode, type, and object maps for files under root.
read_tree() {
  local treeish=$1 root=$2
  local -n _mode=$3
  local -n _type=$4
  local -n _obj=$5
  local entry mode rest type obj path rel prefix
  _mode=()
  _type=()
  _obj=()
  prefix="${root}/"
  while IFS= read -r -d '' entry; do
    mode=${entry%% *}
    rest=${entry#* }
    type=${rest%% *}
    rest=${rest#* }
    obj=${rest%%$'\t'*}
    path=${rest#*$'\t'}
    [[ "$path" == "$prefix"* ]] || continue
    rel=${path#"$prefix"}
    _mode["$rel"]=$mode
    _type["$rel"]=$type
    _obj["$rel"]=$obj
  done < <(git ls-tree -r -z "$treeish" -- "$root")
}

# One ls-tree line for a blob: mode, type, object.
read_blob_entry() {
  local treeish=$1 path=$2 line mode rest type obj
  line=$(git ls-tree "$treeish" -- "$path")
  if [[ -z "$line" ]]; then
    return 1
  fi
  mode=${line%% *}
  rest=${line#* }
  type=${rest%% *}
  rest=${rest#* }
  obj=${rest%%$'\t'*}
  if [[ "$type" != blob ]]; then
    return 1
  fi
  printf '%s %s %s\n' "$mode" "$type" "$obj"
}

dest_for_blob() {
  local src=$1 kind
  if ! kind=$(git cat-file -t "HEAD:${src}" 2>/dev/null); then
    echo "No destination for ${src}." >&2
    return 1
  fi
  if [[ "$kind" != blob ]]; then
    echo "Destination ${src} is not a blob." >&2
    return 1
  fi
  printf '%s\n' "$src"
}

classify_blob() {
  local src=$1 dest=$2 sline dline smode stype sobj dmode dtype dobj
  if ! sline=$(read_blob_entry "$pin" "$src"); then
    echo "Source path ${src} is not a blob." >&2
    policy=1
    return 0
  fi
  if ! dline=$(read_blob_entry HEAD "$dest"); then
    echo "Destination ${dest} is not a blob." >&2
    policy=1
    return 0
  fi
  read -r smode stype sobj <<<"$sline"
  read -r dmode dtype dobj <<<"$dline"
  classify_one "$dest" "$smode" "$stype" "$sobj" "$dmode" "$dtype" "$dobj"
}

dest_for() {
  local src=$1
  local -a cands=()
  local group name cand kind
  if git cat-file -e "HEAD:${src}" 2>/dev/null; then
    cands+=("$src")
  fi
  if [[ "$src" =~ ^crates/([A-Za-z0-9][A-Za-z0-9._-]*)$ ]]; then
    name=${BASH_REMATCH[1]}
    for group in common bn vc tools; do
      cand="crates/${group}/${name}"
      if [[ "$cand" == "$src" ]]; then
        continue
      fi
      if git cat-file -e "HEAD:${cand}" 2>/dev/null; then
        cands+=("$cand")
      fi
    done
  fi
  if [[ ${#cands[@]} -eq 0 ]]; then
    echo "No destination for ${src}." >&2
    return 1
  fi
  if [[ ${#cands[@]} -gt 1 ]]; then
    echo "More than one destination for ${src}: ${cands[*]}." >&2
    return 1
  fi
  kind=$(git cat-file -t "HEAD:${cands[0]}")
  if [[ "$kind" != tree ]]; then
    echo "Destination ${cands[0]} is not a tree." >&2
    return 1
  fi
  printf '%s\n' "${cands[0]}"
}

line_delta() {
  local src=$1 dst=$2 out
  # Count added and removed lines. Skip the two file headers.
  out=$(diff -U0 -- "$src" "$dst" | awk '/^(\+\+\+|---)[[:space:]]/{next} /^[+-]/{c++} END{print c+0}' || true)
  printf '%s\n' "${out:-0}"
}

# BSD grep treats a NUL pattern as an empty pattern and matches every file.
file_is_binary() {
  local size no_nul
  size=$(wc -c <"$1" | tr -d '[:space:]')
  no_nul=$(tr -d '\0' <"$1" | wc -c | tr -d '[:space:]')
  [[ "$size" != "$no_nul" ]]
}

mark_unclassified() {
  local full=$1
  unclassified+=("$full")
  echo "File is neither verbatim, adapted with a diff, nor new: ${full}." >&2
  policy=1
}

add_adapted() {
  local path=$1 lines=$2
  adapted+=("$path")
  adapted_lines=$((adapted_lines + lines))
}

classify_one() {
  local full=$1 smode=$2 stype=$3 sobj=$4 dmode=$5 dtype=$6 dobj=$7
  local src_file dst_file lines
  if [[ -n "$stype" && -z "$dtype" ]]; then
    if [[ "$stype" != blob ]]; then
      mark_unclassified "$full"
      return 0
    fi
    src_file="${work}/src"
    git cat-file blob "$sobj" >"$src_file"
    if file_is_binary "$src_file"; then
      add_adapted "$full" 0
    else
      : >"${work}/empty"
      lines=$(line_delta "$src_file" "${work}/empty")
      add_adapted "$full" "$lines"
    fi
    return 0
  fi
  if [[ -z "$stype" && -n "$dtype" ]]; then
    if [[ "$dtype" != blob ]]; then
      mark_unclassified "$full"
      return 0
    fi
    new_files+=("$full")
    return 0
  fi
  if [[ "$stype" == commit || "$dtype" == commit ]]; then
    if [[ "$stype" == commit && "$dtype" == commit && "$smode" == "$dmode" && "$sobj" == "$dobj" ]]; then
      verbatim+=("$full")
    else
      mark_unclassified "$full"
    fi
    return 0
  fi
  if [[ "$stype" != blob || "$dtype" != blob ]]; then
    mark_unclassified "$full"
    return 0
  fi
  if [[ "$sobj" == "$dobj" && "$smode" == "$dmode" ]]; then
    verbatim+=("$full")
    return 0
  fi
  if [[ "$sobj" == "$dobj" ]]; then
    add_adapted "$full" 0
    return 0
  fi
  src_file="${work}/src"
  dst_file="${work}/dst"
  git cat-file blob "$sobj" >"$src_file"
  git cat-file blob "$dobj" >"$dst_file"
  if file_is_binary "$src_file" || file_is_binary "$dst_file"; then
    add_adapted "$full" 0
    return 0
  fi
  lines=$(line_delta "$src_file" "$dst_file")
  if [[ "$lines" -eq 0 && "$smode" == "$dmode" ]]; then
    mark_unclassified "$full"
    return 0
  fi
  add_adapted "$full" "$lines"
}

classify_tree() {
  local src_root=$1 dst_root=$2
  local -A src_mode=() src_type=() src_obj=()
  local -A dst_mode=() dst_type=() dst_obj=()
  local -A all=()
  local rel full smode stype sobj dmode dtype dobj
  local -a keys=()
  read_tree "$pin" "$src_root" src_mode src_type src_obj
  read_tree HEAD "$dst_root" dst_mode dst_type dst_obj
  if ((${#src_mode[@]})); then
    for rel in "${!src_mode[@]}"; do
      all["$rel"]=1
    done
  fi
  if ((${#dst_mode[@]})); then
    for rel in "${!dst_mode[@]}"; do
      all["$rel"]=1
    done
  fi
  if ((${#all[@]})); then
    while IFS= read -r rel; do
      keys+=("$rel")
    done < <(printf '%s\n' "${!all[@]}" | sort)
  fi
  if ((${#keys[@]} == 0)); then
    return 0
  fi
  for rel in "${keys[@]}"; do
    full="${dst_root}/${rel}"
    smode=${src_mode[$rel]:-}
    stype=${src_type[$rel]:-}
    sobj=${src_obj[$rel]:-}
    dmode=${dst_mode[$rel]:-}
    dtype=${dst_type[$rel]:-}
    dobj=${dst_obj[$rel]:-}
    classify_one "$full" "$smode" "$stype" "$sobj" "$dmode" "$dtype" "$dobj"
  done
}

print_section() {
  local title=$1
  shift
  printf '%s\n' "$title"
  if [[ $# -gt 0 ]]; then
    printf '%s\n' "$@" | sort
  fi
}

print_report() {
  printf 'verbatim: %s\n' "${#verbatim[@]}"
  printf 'adapted: %s\n' "${#adapted[@]}"
  printf 'new: %s\n' "${#new_files[@]}"
  printf 'adapted-lines: %s\n' "$adapted_lines"
  if ((${#verbatim[@]})); then
    print_section "verbatim-files:" "${verbatim[@]}"
  else
    print_section "verbatim-files:"
  fi
  if ((${#adapted[@]})); then
    print_section "adapted-files:" "${adapted[@]}"
  else
    print_section "adapted-files:"
  fi
  if ((${#new_files[@]})); then
    print_section "new-files:" "${new_files[@]}"
  else
    print_section "new-files:"
  fi
  if ((${#unclassified[@]})); then
    print_section "unclassified-files:" "${unclassified[@]}"
  else
    print_section "unclassified-files:"
  fi
}

if [[ $# -gt 1 ]]; then
  usage
  exit 2
fi

root=$(git rev-parse --show-toplevel)
cd "$root" || exit 1

if [[ $# -eq 1 ]]; then
  base=$1
  if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
    echo "Base ${base} is not a commit." >&2
    exit 2
  fi
elif git rev-parse --verify --quiet 'refs/remotes/origin/develop^{commit}' >/dev/null; then
  base=origin/develop
elif git rev-parse --verify --quiet 'refs/heads/develop^{commit}' >/dev/null; then
  base=develop
else
  echo "Give a base commit. origin/develop and develop are absent." >&2
  exit 2
fi

declare -a tokens=()
declare -a sources=()
declare -A seen_path=()
bad=0
while IFS= read -r line || [[ -n "$line" ]]; do
  line=${line%$'\r'}
  [[ "$line" == Migrated-From:* ]] || continue
  if [[ "$line" =~ ^Migrated-From:[[:space:]]+rootwarp/eth-swarm@([0-9a-f]{7,40})[[:space:]]+([^[:space:]]+)[[:space:]]*$ ]]; then
    token=${BASH_REMATCH[1]}
    path=${BASH_REMATCH[2]}
    if ! valid_source_path "$path"; then
      echo "Migrated-From path is not an allowed tree: ${path}." >&2
      bad=1
      continue
    fi
    if [[ -z "${seen_path[$path]:-}" ]]; then
      seen_path["$path"]=1
      tokens+=("$token")
      sources+=("$path")
    fi
  else
    echo "Migrated-From line is not valid: ${line}." >&2
    bad=1
  fi
done < <(git --no-pager log --format=%B "${base}..HEAD")

if [[ "$bad" -ne 0 ]]; then
  exit 2
fi

if [[ ${#sources[@]} -eq 0 ]]; then
  print_report
  exit 0
fi

pin=""
if ! pin=$(esm_resolve_source); then
  exit 1
fi

index=0
while [[ "$index" -lt ${#sources[@]} ]]; do
  token=${tokens[$index]}
  if ! token_matches_pin "$token" "$pin"; then
    echo "Migrated-From names ${token}, not ${pin}." >&2
    exit 1
  fi
  index=$((index + 1))
done

declare -a dests=()
declare -a kinds=()
index=0
while [[ "$index" -lt ${#sources[@]} ]]; do
  src=${sources[$index]}
  if ! kind=$(git cat-file -t "${pin}:${src}" 2>/dev/null); then
    echo "Source path ${src} is not in ${pin}." >&2
    exit 1
  fi
  if [[ "$kind" == tree ]]; then
    if ! dest=$(dest_for "$src"); then
      exit 1
    fi
  elif [[ "$kind" == blob ]]; then
    if ! dest=$(dest_for_blob "$src"); then
      exit 1
    fi
  else
    echo "Source path ${src} is not a tree or a blob." >&2
    exit 1
  fi
  dests+=("$dest")
  kinds+=("$kind")
  index=$((index + 1))
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

index=0
while [[ "$index" -lt ${#sources[@]} ]]; do
  if [[ "${kinds[$index]}" == blob ]]; then
    classify_blob "${sources[$index]}" "${dests[$index]}"
  else
    classify_tree "${sources[$index]}" "${dests[$index]}"
  fi
  index=$((index + 1))
done

print_report
if [[ "$adapted_lines" -gt "$CAP" ]]; then
  echo "Adapted lines are above ${CAP}." >&2
  policy=1
fi
exit "$policy"

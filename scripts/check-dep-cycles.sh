#!/usr/bin/env bash
# Fail when beacon-node crates or common crates form a dependency cycle.
#
# Cargo refuses a cycle of normal dependencies. Cargo accepts a cycle that
# closes through a dev-dependency or a build-dependency. This check reads
# the resolve graph of cargo metadata. Every target, every edge kind, and
# every feature is on, so an optional dependency counts.
# A dev-dependency of a crate on itself does not count.
# The graph keeps crates under crates/bn and crates/common.
# Validator-client cycles stay out of this graph.
# architecture_no_cycles.rs checks the production edges of those crates.
#
# Usage: scripts/check-dep-cycles.sh [path/to/workspace/Cargo.toml]
# Env: CARGO (default cargo). The script needs python3.
#
# Bash 4 or newer is required. macOS /bin/bash is 3.2. When Homebrew bash
# is installed, this script runs again with that binary.
# DEP_CYCLES_BASH4 selects that binary. The default is Homebrew bash.
if [ -z "${BASH_VERSINFO:-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  reexec="${DEP_CYCLES_BASH4:-/opt/homebrew/bin/bash}"
  if [ -x "$reexec" ]; then
    exec "$reexec" "$0" "$@"
  fi
  echo "ERROR: bash 4 or newer is required" >&2
  exit 1
fi
set -euo pipefail

manifest=${1:-"$(cd "$(dirname "$0")/.." && pwd)/Cargo.toml"}
cargo=${CARGO:-cargo}

rc=0
meta=$("$cargo" metadata --locked --all-features --format-version 1 --manifest-path "$manifest") || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "ERROR: cargo metadata failed (exit $rc); a cycle of normal dependencies fails here" >&2
  exit 1
fi
printf '%s' "$meta" | python3 -I -c '
import json, os, sys

meta = json.load(sys.stdin)
members = set(meta["workspace_members"])
names = {p["id"]: p["name"] for p in meta["packages"]}
manifests = {p["id"]: p["manifest_path"] for p in meta["packages"]}
root = meta["workspace_root"]
if not meta.get("resolve") or not members:
    sys.exit("ERROR: cargo metadata has no resolve graph or no workspace members")

def in_scope(pkg_id):
    rel = os.path.relpath(manifests[pkg_id], root)
    parts = rel.split(os.sep)
    return len(parts) >= 3 and parts[0] == "crates" and parts[1] in ("bn", "common")

scope = {pkg_id for pkg_id in members if in_scope(pkg_id)}

def self_dev_edge(node_id, dep):
    return dep["pkg"] == node_id and all(k["kind"] == "dev" for k in dep["dep_kinds"])

edges = {}
for node in meta["resolve"]["nodes"]:
    if node["id"] in scope:
        edges[node["id"]] = sorted(
            d["pkg"] for d in node["deps"]
            if d["pkg"] in scope and not self_dev_edge(node["id"], d))

WHITE, GREY, BLACK = 0, 1, 2
color = dict.fromkeys(edges, WHITE)
cycles = []

def visit(start):
    path, stack = [start], [iter(edges[start])]
    color[start] = GREY
    while stack:
        nxt = next(stack[-1], None)
        if nxt is None:
            color[path.pop()] = BLACK
            stack.pop()
        elif color[nxt] == GREY:
            cycles.append(path[path.index(nxt):] + [nxt])
        elif color[nxt] == WHITE:
            color[nxt] = GREY
            path.append(nxt)
            stack.append(iter(edges[nxt]))

for member in sorted(edges):
    if color[member] == WHITE:
        visit(member)

if cycles:
    for cyc in cycles:
        print("ERROR: dependency cycle: " + " -> ".join(names[i] for i in cyc), file=sys.stderr)
    sys.exit(1)
print(f"no dependency cycles among {len(edges)} workspace crates")
'

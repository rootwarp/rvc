# cl-discv5

discv5 0.12.0 peer discovery with the `eth2`/`cgc`/`nfd` local record (`src/enr.rs`), and the
`ethswarm.discv5.v1` service. `src/service.rs` is the discovery itself; its module docs are the
detailed reference. `src/server.rs` serves `WatchPeers`, `GetLocalEnr`, `FindPeers`,
`UpdateEnr` (the attestation subnets and the custody group count) and `SetBannedNodes` to cl-p2p, and `src/process.rs` is the
`cl-discv5` process that `ethswarm-discv5.service` (`cl-node units`) runs.

## Config

`src/process.rs` has the rules and the exit codes. The node key is the systemd credential `nodekey`
(crate `node-key`), the same key as that of cl-p2p. cl-discv5 logs its node ID at the start: it is the
`node_id` of cl-chain. The custody group count of the record comes from cl-chain, through cl-p2p. The old
key `cgc` is refused: `custody_groups` of cl-chain is the setting.

```toml
# /etc/ethswarm/cl-discv5.toml
network_dir = "/etc/ethswarm/network"   # or: network = "sepolia"
metrics_port = 9103

[socket]
group = 992                             # the GID of ethswarm-discv5

[callers]
cl-p2p = 991                            # the UID of ethswarm-p2p

[methods]                               # exactly these five, to cl-p2p only (SetBannedNodes may be missing)
"/ethswarm.discv5.v1.DiscoveryService/WatchPeers" = ["cl-p2p"]
"/ethswarm.discv5.v1.DiscoveryService/GetLocalEnr" = ["cl-p2p"]
"/ethswarm.discv5.v1.DiscoveryService/FindPeers" = ["cl-p2p"]
"/ethswarm.discv5.v1.DiscoveryService/UpdateEnr" = ["cl-p2p"]
"/ethswarm.discv5.v1.DiscoveryService/SetBannedNodes" = ["cl-p2p"]

[discv5]
mode = "public"                  # public, devnet or local: the routing table's IP rules
bootnodes = ["enr:<record>"]
# listen_ip = "0.0.0.0"  udp_port = 9000  tcp_port = 9000  (cl-p2p's port, in our record)
# enr_ip = "<our IPv4 address>"  lookup_interval_ms = 30000  lookup_peers = 16
# state_dir = "/var/lib/ethswarm-discv5"  # the unit's StateDirectory: table.enrs and local.enr
```

## FindPeers

`FindPeers` (`src/subnet_query.rs`, served by `src/server.rs`) runs a lookup for the peers that
serve at least one wanted attestation subnet (`attnets`), sync-committee subnet (`syncnets`) or
custody column. A peer's custody columns are `das::custody_columns` of its node ID and `cgc`; a
record without `cgc` counts as `CUSTODY_REQUIREMENT` (4), an empty one as 0 (no column), and one
above 128 or not in its canonical form matches nothing. The predicate is ANDed with the IP rules
and our exact `eth2.fork_digest` inside the lookup, and every result is checked against both
again. Unlike the routing table, `FindPeers` takes no peer on another digest whose `nfd` is ours,
nor one on our digest before a change while its grace lasts: the status handshake would drop it.

- **Request.** Every index below its count (64, 4, 128), no list with more entries than its count,
  at least one index wanted, `target` at least 1 (capped at 16); otherwise `INVALID_ARGUMENT`,
  before any frame. A message of more than 64 KiB, to any method, is `OUT_OF_RANGE`. `fork_digest`
  empty means ours; another 4-byte digest is `FAILED_PRECONDITION`, another length
  `INVALID_ARGUMENT`.
- **Answer.** Our hello, then the dialable candidates ranked by coverage (how many wanted subnets
  and columns each serves, ties in node ID order), at most `target`, then the end.
- **Bounds.** At most 16 requests wait or run at once; one more is `RESOURCE_EXHAUSTED`, before any
  frame. At most two lookups run at once (the periodic lookups are not counted); a request waits
  for one until its `grpc-timeout` passes, at most 60 s, which is also the limit without one
  (`DEADLINE_EXCEEDED`). No lookup starts for a request whose time is over. A lookup holds its slot
  until it ends (discv5 cannot cancel it), even when its request's deadline passes or its client
  goes first. The ranked peers of up to 64 queries are cached for the rest of the slot (from the
  network config's genesis time and slot duration) and our fork digest; a full cache drops its
  oldest query.
- **Custody.** The lookup, the check of its results and the ranking judge the same record, so the
  server remembers the columns of up to 1,024 node IDs at a `cgc` and computes them once.

## Lookup targets

discv5 asks a node only for three log2 distances: the one from it to the target of the lookup,
one more and one less. At 256 there is no distance above, so it asks for 256, 255 and 254: the
same three as at 255. From a random target the distance is 256 for half of the targets, 255 for
a quarter, and so on. A peer that only one node knows, and that is close to that node, is thus
asked for rarely. With five local nodes, one of them the only one that knows the others, and a
wanted node at distance 242 from it, 16 of 16 runs did not find that node in 60 s (#2101,
#2103): one random target in about 9,000 asks for 242.

`src/targets.rs` gives the repeated lookups their targets. Every second lookup keeps its random
target, which gives the spread over the ID space. The other one gets a near target: an ID at
distance 255, 252, … 234 from a boot node of the config in turn. It has the bits of the boot
node above the bit of that distance, the other value in that bit, and random bits below it. So
the distance is exact, and no two lookups have the same target. The boot node is then asked for
every distance from 256 down to 233 once in 16 lookups (`targets::round`), and with `n` boot
nodes in `16 × n`. No lookup is added, and a lookup with a near target sends what any lookup
sends.

- **Two counts.** The periodic lookups and those of `FindPeers` count their lookups apart
  (`targets::Lookup`), so each of the two gets a near target for every second lookup of its
  own. With one count, two callers that take turns one to one gave every near target to one of
  them. A periodic lookup with `lookup_peers = 1` can end when the boot node has answered,
  before it asks the peer that the boot node named, so `FindPeers` then did not get that peer.
- **Small tables only.** A near target needs a routing table of fewer than 16 records
  (`SMALL_TABLE`) that holds the boot node. On a larger network more than one node knows a
  peer, and every target is random, as before.
- **Who picks a target.** Only the count of the lookups and the `bootnodes` of our own config
  (`Discovery::add_boot_node`). A record of the saved table, or one that a remote node gave, is
  never the base of a target (`Discovery::add_enr`), so a remote node cannot move a target
  towards an ID that it chose. It can add records until the table is no longer small: then
  every target is random. Our own record in `bootnodes` is refused and is no base. The tests of
  `src/targets.rs` and `only_a_boot_node_is_a_base_of_the_lookup_targets` check this.
  `tests/service.rs` checks both calls on the running process: `FindPeers` and a watcher of the
  peers get a peer at distance 242 from the boot node of the config.
- **What stays.** A peer at a distance below 233 from the only node that knows it (a
  probability of 2^-24 for a pair of nodes), a peer that only a node outside the config knows,
  and a table of 16 records or more are found by the random targets only. A node answers one
  request with at most 16 records.

## Malformed records

A record with one consensus field that does not decode (`eth2`, `cgc`, `nfd`, `attnets`,
`syncnets`) is refused as a whole, and not read as "serves none". It leaves the routing table, no
`WatchPeers` or `FindPeers` answer has it, and the config refuses it as a boot node. The spec does
not ask for this. Only the node that signs a record can put such a field in it, so the rule costs no
other node its place.

## Bans

cl-p2p sends the nodes that it bans (`SetBannedNodes`), each 12 s and at each change. cl-discv5
keeps them in memory only, drops their packets and their table records, and names them in no
`WatchPeers` or `FindPeers` answer. The ACL may leave the method out: then no ban gets here.

## Routing-table rules

`NetworkMode` picks the IP rules. Public mode accepts only globally routable addresses (every
address a record advertises must pass); devnet mode also accepts loopback and private ones and
refuses only addresses that can never be contacted (unspecified, broadcast, multicast); local
mode accepts local addresses only (`is_local_ip`: loopback, RFC 1918, link-local, CGNAT, IPv6
unique-local and link-local), so a node on a devnet's own network (the devnet probe) never
queries or pings a public host, whatever record a peer hands it. The
rules are discv5's `table_filter`, a bare `fn` pointer, so it cannot hold the fork digest.

- **Lookups** (`Discovery::find_peers_matching`, `Discovery::find_peers` for any peer) run
  `find_node_predicate` with the fork digest, the IP rules and the lookup's own predicate, and
  check every returned record against them again (`FindPeers` wants our exact digest). A lookup
  ends after `DiscoveryConfig::query_timeout` (`DEFAULT_QUERY_TIMEOUT`, 15 s) with the peers it
  has, before the 60 s limit of a `FindPeers` request (`MAX_REQUEST_TIME`). discv5 returns only
  peers that answered the lookup, so `find_peers_matching` adds the other matching records of the
  routing table, without banned nodes, one record for each node.
- **Events** (`Events::next`) surface `Discovered` and `SessionEstablished` only for records
  on our fork digest within the IP rules, and a session only from a source address within the
  IP rules.

## Table eviction

discv5 0.12 skips `table_filter` on some insertions: an incoming session
(`Service::inject_session_established` → `connection_updated`) inserts the peer unchecked, and
`Service::discovered` sends `Event::Discovered` before it applies the filter. `table_filter`
never sees the fork digest, so a record on another fork digest gets in through every path,
`add_enr` included. `Discovery` therefore removes such records itself. Each judgement and its
removal run under one write lock of the routing table (`Discv5::with_kbuckets`), on the entry
the table holds at that moment. A newer conforming record that lands meanwhile is never removed
for what an older one carried. The counter moves under the same lock, so nobody sees the removal
before the count.

- **On the event.** `Events::next` judges the routing-table copy of the peer every
  `Discovered`, `SessionEstablished` and `NodeInserted` event names, and evicts it when it
  fails the IP rules (`ip_rule`) or is on another fork digest or none (`fork_digest`). The
  table's copy is judged, not the event's record, so a peer relaying an old record of a node
  cannot get that node evicted. This runs only while the stream is polled.
- **Periodic sweep.** A task walks the whole table every `DiscoveryConfig::sweep_interval`
  (`SWEEP_INTERVAL`, 5 s) and evicts by the same rules. It is the backstop for an insertion
  that raised no event, an event dropped from a full event channel, or a stream nobody polls.
  It starts as soon as discv5 runs, before the event stream opens. A `Discovery::start` dropped
  while it waits for the stream still leaves discv5 swept, and a retry only opens the stream.
  Dropping the `Discovery` aborts it.
- **Fork digest.** The fork rule reads the local record's `eth2` each time, so it follows a
  local-record update at a fork or BPO boundary. A local `eth2` that stops decoding keeps the
  digest last read.
- **Boot nodes.** A record added through `Discovery::add_enr` is exempt from the fork rule
  (boot nodes often carry a stale digest, or none, and are the only seeds until the first
  lookup), never from the IP rules (`add_enr` refuses those anyway). `add_enr` holds the
  exemptions across the insertion and its rollback, so a failing call cannot drop an exemption
  that a concurrent call for the same node set.
- **Metric.** `discv5_table_evictions_total{reason="ip_rule"|"fork_digest"}`, one per record
  removed, on the registry passed to `EvictionMetrics::register` (`Discovery::with_metrics`).
  The binary registers it on the service's registry without a prefix, so `/metrics` shows it
  under this name (`process::serve`).

Devnet mode is unchanged: loopback and private records stay; only the fork rule and the
never-contactable addresses evict.

### Residual

Between insertion and eviction, a record that fails the rules occupies a routing-table slot,
and discv5 can use it as a query seed and hand it out in its own NODES responses. That window
is at most one sweep interval (5 s by default, plus scheduling delay), and usually ends at the
record's own event. A peer that keeps dialing gets back in on each new session, each time for
at most one more interval. The record is never returned by `find_peers` and never surfaced by
`Events::next` meanwhile. The session's source address is not a table record, so a session
from a refused source whose record passes stays in the table (and is not surfaced).

Pending kbucket entries are out of eviction's reach. When a bucket is full, discv5 keeps one
candidate for it in a pending slot, and an incoming session can put a refused peer there. discv5
0.12 lets the table show that entry but has no way to clear it: `PendingEntry::remove` only
removes bucket nodes. So the refused peer holds the pending slot until discv5 promotes it, after
its pending timeout (60 s), or drops it. While pending it is no lookup seed and is in no NODES
response, but it keeps a conforming candidate out of the slot. Once promoted, its
`NodeInserted` event or the next sweep evicts it. The sweep's own table walk promotes due
entries, and it judges them under the same lock.

The full fix is upstream: discv5 running `table_filter` on every insertion, including
`connection_updated` for incoming sessions. A patched discv5 would need a git dependency
outside the `deny.toml` `allow-git` list, so this crate keeps the outer filters and the
eviction instead.

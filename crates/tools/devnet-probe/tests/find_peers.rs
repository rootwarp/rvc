//! `devnet-probe find-peers`, the binary, against six cl-discv5 nodes on loopback UDP with other
//! `attnets` and custody each: `FindPeers` returns only the nodes that serve what is wanted,
//! ranked by overlap, and the exit code says so. And against a bootnode that alone knows a node
//! close to it: the bootnodes are the bases of the near targets of our own cl-discv5 (#2135),
//! those of `--bootnode` and the node of each `--api`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_discv5::enr::{
    build_local_enr, fork_id, set_attnets, set_cgc, CombinedKey, Enr, LocalAddr, NodeId,
    DEFAULT_QUIC_PORT,
};
use cl_discv5::server::{DiscoveryServer, PeerFeed, PeerSource};
use cl_discv5::service::{Discovery, DiscoveryConfig, Events, NetworkMode, ServiceError};
use cl_discv5::subnet_query::{Wanted, MAX_CONCURRENT_LOOKUPS};
use consensus_types::das;
use consensus_types::primitives::U256;
use devnet_probe::fixtures::{devnet, now_ms, on_free_udp_port, FixtureChain, SPEC};
use p2p_wire::enr::ForkFields;
use p2p_wire::rpc::messages::ForkDigest;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

/// A running node with these `attnets`, its secret key filled with the byte `secret`; without a
/// `cgc`, its record has no such field.
async fn node(secret: u8, attnets: u64, cgc: Option<u64>) -> (Discovery, Events) {
    node_with_key([secret; 32], attnets, cgc).await
}

/// [`node`] with the secret key `secret`.
async fn node_with_key(secret: [u8; 32], attnets: u64, cgc: Option<u64>) -> (Discovery, Events) {
    let fork: ForkFields = devnet().fork_fields(now_ms()).unwrap();
    on_free_udp_port(|port| async move {
        let key = CombinedKey::secp256k1_from_bytes(&mut secret.clone()).unwrap();
        let addr = LocalAddr {
            ip: Ipv4Addr::LOCALHOST,
            tcp_port: port,
            udp_port: port,
            quic_port: DEFAULT_QUIC_PORT,
        };
        let mut enr = build_local_enr(&key, &fork, 4, &addr).unwrap();
        set_attnets(&mut enr, &key, attnets).unwrap();
        match cgc {
            Some(cgc) => drop(set_cgc(&mut enr, &key, cgc).unwrap()),
            None => {
                let none = std::iter::empty::<(&str, &[u8])>();
                enr.remove_insert(std::iter::once("cgc"), none, &key)
                    .unwrap();
            }
        }
        let mut config = DiscoveryConfig::new(Ipv4Addr::LOCALHOST.into(), NetworkMode::Local);
        config.udp_port = port;
        let mut node = Discovery::new(enr, key, &config).unwrap();
        let events = node.start().await?;
        Ok::<_, ServiceError>((node, events))
    })
    .await
}

/// The nodes: the arguments of [`node`]. The last two, which serve nothing, are the bootnodes. The
/// keys are fixed for the node IDs that [`net`] checks, and so that each of the first four serves
/// some of the fourth one's columns.
const NODES: [(u8, u64, Option<u64>); 6] = [
    (18, 0b0111, Some(4)),
    (23, 0b0011, Some(8)),
    (1, 0b0001, Some(128)),
    (10, 0b1000, None),
    (6, 0, Some(0)),
    (7, 0, Some(0)),
];

struct Net {
    /// The two nodes that know the four others, as text.
    boots: [String; 2],
    /// The records of the four others: `cgc` 4, 8, 128 and none (4).
    records: Vec<Enr>,
    _nodes: Vec<(Discovery, Events)>,
}

/// Starts [`NODES`]. Every lookup finds the four that serve something, whatever its target:
/// discv5 asks a node only for the three log2 distances next to the one from it to the target. The
/// bootnodes are in opposite halves of the ID space, so one of them is at distance 256 from the
/// target and is asked for 256, 255 and 254. That holds for a random target and for one near a
/// bootnode (`cl_discv5::targets`): its distance from that bootnode is 255 at most, whatever its
/// lower bits, so it is in the half of that bootnode. Our own cl-discv5 has both kinds, because
/// `--bootnode` makes a base of the near targets. The four others are at one of these from both.
async fn net() -> Net {
    let mut nodes = Vec::new();
    for (secret, attnets, cgc) in NODES {
        nodes.push(node(secret, attnets, cgc).await);
    }
    let mut records: Vec<Enr> = nodes.iter().map(|(node, _)| node.local_enr()).collect();
    let boots = records.split_off(4);
    let xor = |a: &Enr, b: &Enr| a.node_id().raw()[0] ^ b.node_id().raw()[0];
    assert!(xor(&boots[0], &boots[1]) >= 0x80, "distance 256");
    for (boot, (node, _)) in boots.iter().zip(&nodes[4..]) {
        for enr in &records {
            assert!(xor(boot, enr) >= 0x20, "distance 254 or more");
            node.add_enr(enr.clone()).unwrap();
        }
    }
    Net {
        boots: [boots[0].to_base64(), boots[1].to_base64()],
        records,
        _nodes: nodes,
    }
}

fn id(enr: &Enr) -> String {
    devnet_probe::api::hex0x(&enr.node_id().raw())
}

/// Runs the binary; its exit code, its stdout and the node IDs of the candidates, in order.
async fn probe(args: &[&str]) -> (Option<i32>, String, Vec<String>) {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_devnet-probe"));
    let out = command.arg("find-peers").args(args).output().await.unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let candidate = |line: &str| {
        let (_, rest) = line.split_once(": candidate ")?;
        let (_, node) = rest.split_once("node ")?;
        Some(node.split(',').next()?.to_owned())
    };
    let ids = text.lines().filter_map(candidate).collect();
    (out.status.code(), text, ids)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attnets_give_only_matching_peers_by_overlap() {
    let net = net().await;
    let query = [
        "--bootnode",
        &net.boots[0],
        "--bootnode",
        &net.boots[1],
        "--listen",
        "127.0.0.1:0",
        "--attnets",
        "0,1,2",
    ];
    let (code, out, ids) = probe(&[&query[..], &["--min-peers", "3"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    let last = &ids[ids.len() - 3..];
    let want: Vec<String> = net.records[..3].iter().map(id).collect();
    assert_eq!(last, want, "{out}");
    assert!(
        out.contains("predicate: 3 candidates, 0 non-matching"),
        "{out}"
    );
    assert!(
        out.contains("ranking: overlaps [3, 2, 1] never increase"),
        "{out}"
    );
    assert!(out.ends_with("verdict: PASS (2/2 checks)\n"), "{out}");

    // One more than there are: the predicate and the ranking hold, and the run fails.
    let more = [&query[..], &["--min-peers", "4", "--deadline", "3"]].concat();
    let (code, out, _) = probe(&more).await;
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("FAIL attnets 0,1,2 columns -: minimum: 3 distinct"),
        "{out}"
    );
    assert!(
        !out.contains("FAIL attnets 0,1,2 columns -: predicate"),
        "{out}"
    );
}

/// The wanted columns are the four of the node without a `cgc`; the overlaps of the others follow
/// from their node IDs. The bootnodes, with an empty `cgc`, serve none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn columns_give_only_matching_peers_by_overlap() {
    let net = net().await;
    let custody = |n: usize, cgc| {
        let node = U256::from_be_bytes(net.records[n].node_id().raw());
        das::custody_columns(node, cgc).unwrap()
    };
    let wanted = custody(3, 4);
    let mut want: Vec<(usize, String)> = [(0, 4), (1, 8), (2, 128), (3, 4)]
        .into_iter()
        .map(|(n, cgc)| {
            let mine = custody(n, cgc);
            let overlap = wanted.iter().filter(|c| mine.contains(c)).count();
            (overlap, id(&net.records[n]))
        })
        .collect();
    want.sort_by_key(|(overlap, node)| (std::cmp::Reverse(*overlap), node.clone()));
    let overlaps: Vec<usize> = want.iter().map(|(overlap, _)| *overlap).collect();
    assert_eq!(overlaps, [4, 4, 2, 1], "all four serve some");
    let csv = wanted
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let min = want.len().to_string();
    let common = [
        "--bootnode",
        &net.boots[0],
        "--bootnode",
        &net.boots[1],
        "--listen",
        "127.0.0.1:0",
        "--deadline",
        "20",
    ];
    let query = ["--columns", &csv, "--min-peers", &min];
    let (code, out, ids) = probe(&[&common[..], &query[..]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    let want: Vec<String> = want.into_iter().map(|(_, node)| node).collect();
    assert_eq!(ids[ids.len() - want.len()..], want, "{out}");
    assert!(out.contains("cgc 4 (no field)"), "{out}");
    for boot in &net.boots {
        assert!(!ids.contains(&id(&boot.parse().unwrap())), "{out}");
    }

    // Each column has two peers at least: the supernode and the node without a cgc.
    let each = ["--each-column", &csv, "--min-per-column", "2"];
    let (code, out, _) = probe(&[&common[..], &each[..]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    let met = |l: &&str| l.contains("PASS") && l.contains("minimum: ");
    assert_eq!(out.lines().filter(met).count(), 4, "{out}");
}

/// #2135: a node that only the bootnode knows, at log2 distance 242 from it. A lookup asks the
/// bootnode for 242 only when its target is at 241, 242 or 243 from it: one random target in about
/// 9,000, and one near target in 8. `--bootnode` makes the bootnode a base of the near targets of
/// our own cl-discv5 (`Discovery::add_boot_node`), so the tenth lookup has such a target. The eight
/// columns are eight queries, and so eight lookups in a round of the probe.
///
/// The deadline is 60 s, which leaves each lookup 12 s. With 20 s a lookup has 4 s, and two or
/// three slow ones on a loaded runner use the deadline up. A run ends when the node is found, so
/// a good run takes no longer with the higher deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_close_to_the_bootnode_is_found() {
    let [(boot, _boot_events), (near, _near_events)] = a_node_close_to_a_bootnode().await;
    let boot = boot.local_enr().to_base64();
    let common = ["--bootnode", &boot, "--listen", "127.0.0.1:0"];
    let (code, out, ids) = probe(&[&common[..], &EACH_OF_EIGHT[..]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(ids.contains(&id(&near.local_enr())), "{out}");
}

/// The queries of the tests of a node close to a bootnode: eight columns, so eight lookups in a
/// round of the probe, and the deadline of [`a_node_close_to_the_bootnode_is_found`].
const EACH_OF_EIGHT: [&str; 6] = [
    "--each-column",
    "0,1,2,3,4,5,6,7",
    "--min-per-column",
    "1",
    "--deadline",
    "60",
];

/// A bootnode that serves nothing, and a supernode at log2 distance 242 from it that only the
/// bootnode knows. The secret keys are zero but for their last two bytes: 5 and 209 give that
/// distance.
async fn a_node_close_to_a_bootnode() -> [(Discovery, Events); 2] {
    let secret = |seed: u16| {
        let mut secret = [0u8; 32];
        secret[30..].copy_from_slice(&seed.to_be_bytes());
        secret
    };
    let boot = node_with_key(secret(5), 0, Some(0)).await;
    let near = node_with_key(secret(209), 0, Some(128)).await;
    let (boot_id, near_id) = (boot.0.local_enr().node_id(), near.0.local_enr().node_id());
    let differ = U256::from_be_bytes(boot_id.raw()) ^ U256::from_be_bytes(near_id.raw());
    assert_eq!(256 - differ.leading_zeros(), 242, "the keys");
    boot.0.add_enr(near.0.local_enr()).unwrap();
    [boot, near]
}

/// The beacon API of a node on the fixture devnet whose `/eth/v1/node/identity` has `record`:
/// its URL.
async fn api_of_the_node_with(record: &Enr) -> String {
    let chain = FixtureChain::default();
    chain.with(|s| {
        s.genesis = Some((devnet().genesis(), [0, 0, 0, 1]));
        s.spec = Some(SPEC.into());
        s.identity = Some(("16Uiu2HAmUnused".into(), record.to_base64()));
    });
    format!("http://{}", chain.serve().await.addr)
}

/// The node of an `--api` is a boot node as one of `--bootnode` is: a base of the near targets
/// of our own cl-discv5. No `--bootnode` is given, so the record of the bootnode comes only from
/// `/eth/v1/node/identity`, and the network from the spec and the genesis of that API. As a
/// record that is only in the routing table (`Discovery::add_enr`), the bootnode gets random
/// targets only, and one in about 9,000 finds the node close to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_close_to_the_node_of_an_api_is_found() {
    let [(boot, _boot_events), (near, _near_events)] = a_node_close_to_a_bootnode().await;
    let api = api_of_the_node_with(&boot.local_enr()).await;
    let common = ["--api", &api, "--listen", "127.0.0.1:0"];
    let (code, out, ids) = probe(&[&common[..], &EACH_OF_EIGHT[..]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("1 of 1 bootnodes in the routing table"),
        "{out}"
    );
    assert!(ids.contains(&id(&near.local_enr())), "{out}");
}

/// Runs the binary against a cl-discv5 server over `source` (`--discv5-socket`), on the network of
/// `--api`.
async fn probe_running<S: PeerSource>(
    source: S,
    args: &[&str],
) -> (Option<i32>, String, Vec<String>) {
    let link = ipc::Link::network(Arc::clone(devnet().network()), 1).unwrap();
    let (_stop, stopped) = tokio::sync::watch::channel(false);
    let slots = Arc::new(|| u64::try_from(now_ms() / 1000).unwrap());
    let server = DiscoveryServer::new(link, Arc::new(source), PeerFeed::default(), stopped, slots);
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cl-discv5.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let routes = tonic::service::Routes::new(server.into_service());
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        routes,
        std::future::pending(),
    ));
    let chain = FixtureChain::default();
    chain.with(|s| {
        s.genesis = Some((devnet().genesis(), [0, 0, 0, 1]));
        s.spec = Some(SPEC.into());
    });
    let api = format!("http://{}", chain.serve().await.addr);
    let server = ["--discv5-socket", socket.to_str().unwrap(), "--api", &api];
    probe(&[&server[..], args].concat()).await
}

/// `--discv5-socket`: a cl-discv5 server that runs, on the network of `--api`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_cl_discv5_is_asked_over_its_socket() {
    let net = net().await;
    let (own, _events) = node(2, 0, Some(4)).await;
    for boot in &net.boots {
        own.add_enr(boot.parse().unwrap()).unwrap();
    }
    let (code, out, ids) = probe_running(own, &["--attnets", "1,2", "--min-peers", "2"]).await;
    assert_eq!(code, Some(0), "{out}");
    let want: Vec<String> = net.records[..2].iter().map(id).collect();
    assert_eq!(ids[ids.len() - 2..], want, "{out}");
}

/// Lookups that end only in groups of [`MAX_CONCURRENT_LOOKUPS`], each with the one record.
struct Together {
    record: Enr,
    group: tokio::sync::Barrier,
}

impl PeerSource for Together {
    fn local_enr(&self) -> Enr {
        self.record.clone()
    }

    fn table_records(&self) -> Vec<Enr> {
        Vec::new()
    }

    fn fork_digest(&self) -> ForkDigest {
        fork_id(&self.record).unwrap().fork_digest
    }

    fn set_attnets_and_cgc(&self, _: u64, _: Option<u64>) -> Result<bool, ServiceError> {
        unreachable!("no UpdateEnr in these tests")
    }

    fn set_banned(&self, _: &[(NodeId, Duration)]) {}

    fn is_banned(&self, _: &NodeId) -> bool {
        false
    }

    async fn find_matching(&self, _: Wanted, _: usize) -> Result<Vec<Enr>, ServiceError> {
        self.group.wait().await;
        Ok(vec![self.record.clone()])
    }
}

/// `--each-column` asks for [`MAX_CONCURRENT_LOOKUPS`] columns at once: one at a time, no lookup
/// here would end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_column_runs_its_lookups_together() {
    let (supernode, _events) = node(2, 0, Some(128)).await;
    let source = Together {
        record: supernode.local_enr(),
        group: tokio::sync::Barrier::new(MAX_CONCURRENT_LOOKUPS),
    };
    let each = ["--each-column", "0,1,2,3,4,5,6,7", "--min-per-column", "1"];
    let args = [&each[..], &["--deadline", "20"]].concat();
    let (code, out, _) = probe_running(source, &args).await;
    assert_eq!(code, Some(0), "{out}");
    let met = |l: &&str| l.contains("PASS") && l.contains("minimum: 1 distinct");
    assert_eq!(out.lines().filter(met).count(), 8, "{out}");
}

#[tokio::test]
async fn a_usage_error_exits_64() {
    let (code, out, _) = probe(&["--attnets", "0"]).await;
    assert_eq!((code, out.as_str()), (Some(64), ""));
}

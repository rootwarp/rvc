//! `find-peers`: asks the `FindPeers` of cl-discv5 for attestation subnets or custody columns, and
//! judges every answer against the records in it.
//!
//! - **The server** is cl-discv5's own ([`cl_discv5::server::DiscoveryServer`] over a running
//!   [`Discovery`]), in this process on a socket in a temp directory, with a fresh key and the
//!   records of `--bootnode` and of every `--api`'s node in its routing table. They are its boot
//!   nodes, as the `bootnodes` of the config are for cl-discv5: every second lookup of `FindPeers`
//!   has a target near one of them while the table is small ([`cl_discv5::targets`]). With
//!   `--discv5-socket`, it is the cl-discv5 that runs there, with the peers that it has. Its ACL
//!   must let our user call `FindPeers`.
//! - **The network** is the pinned one of `--network`, or the one of the first `--api` (its spec and
//!   genesis), and every `--api` must have the same genesis. With `--bootnode` alone, our record
//!   takes the fork fields of the bootnodes' records, which must agree.
//! - **An answer** ([`judge_answer`]) passes if each record serves at least one wanted subnet or
//!   column (predicate) and no record serves more of them than the one before it (ranking). What a
//!   record serves is read from its `attnets`, node ID and `cgc` here ([`Judged`]), not with the
//!   query code of cl-discv5: that is the code under test. No `cgc` is `CUSTODY_REQUIREMENT` (4);
//!   an empty one is 0.
//! - **Rounds**: a query with fewer distinct matching candidates than it needs is asked again until
//!   the deadline, which all queries share. Every answer that differs from the one before is
//!   judged. At most [`MAX_CONCURRENT_LOOKUPS`] queries run at once, as the server allows. A
//!   lookup of our own server ends in time for each query to have one before the deadline
//!   ([`FindPeersArgs::query_timeout`]). The server caches an answer for the rest of its slot; ours counts a second as a slot, so that each
//!   round is a new lookup.

use crate::api::{hex0x, ProbeApi, DEFAULT_API_TIMEOUT};
use crate::cli::{seconds, unknown_argument};
use crate::devnet::Devnet;
use crate::report::Check;
use cl_discv5::enr::{build_local_enr, CombinedKey, Enr, EnrFields, LocalAddr, DEFAULT_QUIC_PORT};
use cl_discv5::server::{DiscoveryServer, PeerFeed};
use cl_discv5::service::{Discovery, DiscoveryConfig, Events, NetworkMode, DEFAULT_QUERY_TIMEOUT};
use cl_discv5::subnet_query::{MAX_CONCURRENT_LOOKUPS, MAX_TARGET};
use consensus_types::das::{self, CUSTODY_REQUIREMENT, NUMBER_OF_COLUMNS};
use consensus_types::primitives::U256;
use consensus_types::Mainnet;
use ethswarm_proto::common::Hello;
use ethswarm_proto::discv5 as pb;
use futures::{stream, StreamExt};
use ipc::envelope::DigestTable;
use ipc::frame::Inbound;
use ipc::hello::{spec_pin, system_ms, API_VERSION_V1};
use ipc::Link;
use network_config::{ForkName, ForkSchedule, Network, ScheduledFork};
use p2p_wire::enr::{ForkFields, NO_NEXT_FORK_DIGEST};
use p2p_wire::gossip::topic::ATTESTATION_SUBNET_COUNT;
use p2p_wire::rpc::messages::ForkDigest;
use pb::discovery_service_client::DiscoveryServiceClient;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use testkit::collector::ReferenceApiUrl;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tonic::transport::Channel;

/// The check's name, and the subcommand.
pub const NAME: &str = "find-peers";
/// The exit code of a usage error of this subcommand (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;
/// How long the queries may take by default.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(60);
/// The candidates each column of `--each-column` needs by default.
pub const DEFAULT_MIN_PER_COLUMN: usize = 3;
/// The pause between two rounds of queries.
const ROUND_PAUSE: Duration = Duration::from_millis(500);
/// How many free ports are tried for a listen port of 0: another process can take one first.
const PORT_ATTEMPTS: usize = 5;

/// One `FindPeers` query, and how many distinct matching candidates it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The wanted attestation subnets.
    pub attnets: Vec<u8>,
    /// The wanted custody columns.
    pub columns: Vec<u8>,
    /// The candidates it needs.
    pub min: usize,
}

impl std::fmt::Display for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "attnets {} columns {}",
            list(&self.attnets),
            list(&self.columns)
        )
    }
}

/// `1,2,3`, or `-` for none.
fn list(indexes: &[u8]) -> String {
    let texts: Vec<String> = indexes.iter().map(u8::to_string).collect();
    if texts.is_empty() {
        "-".into()
    } else {
        texts.join(",")
    }
}

/// The arguments of `find-peers`.
#[derive(Debug, Clone, PartialEq)]
pub struct FindPeersArgs {
    /// The records the routing table starts from.
    pub bootnodes: Vec<Enr>,
    /// Beacon APIs: each one's node is a bootnode too, and the first gives the network.
    pub apis: Vec<ReferenceApiUrl>,
    /// A pinned network, in place of the one of the first API.
    pub network: Option<Network>,
    /// The socket of a cl-discv5 that runs, in place of our own.
    pub socket: Option<PathBuf>,
    /// The IP rules of our own cl-discv5: `Local` or `Public`.
    pub mode: NetworkMode,
    /// The UDP address of our own cl-discv5; port 0 is a free one.
    pub listen: SocketAddr,
    /// What is asked for.
    pub queries: Vec<Query>,
    /// The most candidates of one answer.
    pub target: usize,
    /// How long all queries together may take.
    pub deadline: Duration,
}

impl FindPeersArgs {
    /// How long a lookup of our own cl-discv5 runs at most: [`DEFAULT_QUERY_TIMEOUT`], or less if
    /// the queries, [`MAX_CONCURRENT_LOOKUPS`] at once, would not all have one within the
    /// deadline. The share of one more lookup stays free: 8 columns in 60 s get 12 s each, as 4
    /// times 15 s would leave the last two no time to answer.
    #[must_use]
    pub fn query_timeout(&self) -> Duration {
        let rounds = self.queries.len().div_ceil(MAX_CONCURRENT_LOOKUPS);
        let shares = u32::try_from(rounds + 1).unwrap_or(u32::MAX);
        DEFAULT_QUERY_TIMEOUT.min(self.deadline / shares)
    }
}

/// The number `text`, from `min` to `max`.
fn number(flag: &str, text: &str, min: usize, max: usize) -> Result<usize, String> {
    let number = text.parse().ok().filter(|n| (min..=max).contains(n));
    number.ok_or_else(|| format!("{flag}: want a number from {min} to {max}"))
}

/// The indexes of `csv`, each below `count`, sorted and without repeats.
fn indexes(flag: &str, csv: &str, count: u64) -> Result<Vec<u8>, String> {
    let index = |text: &str| text.trim().parse().ok().filter(|n| u64::from(*n) < count);
    let set: Option<BTreeSet<u8>> = csv.split(',').map(index).collect();
    set.map(|set| set.into_iter().collect())
        .ok_or_else(|| format!("{flag}: want indexes below {count}, separated by commas"))
}

/// Parses the arguments after `find-peers`.
///
/// # Errors
///
/// What is wrong with them, without a value that may hold a URL.
pub fn parse(argv: &[String]) -> Result<FindPeersArgs, String> {
    let mut args = FindPeersArgs {
        bootnodes: Vec::new(),
        apis: Vec::new(),
        network: None,
        socket: None,
        mode: NetworkMode::Local,
        listen: SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        queries: Vec::new(),
        target: MAX_TARGET,
        deadline: DEFAULT_DEADLINE,
    };
    let (mut attnets, mut columns, mut each) = (None, None, None);
    let (mut min_peers, mut min_per_column, mut listen) = (None, None, None);
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        if !flag.starts_with("--") {
            return Err(unknown_argument(flag));
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"));
        let value = value.map(String::as_str);
        match flag.as_str() {
            "--bootnode" => {
                let enr = value?.parse::<Enr>();
                args.bootnodes
                    .push(enr.map_err(|e| format!("--bootnode: not a node record: {e}"))?);
            }
            "--api" => args
                .apis
                .push(ReferenceApiUrl::parse(value?).map_err(|e| format!("--api: {e}"))?),
            "--network" => args.network = Some(value?.parse()?),
            "--network-mode" => {
                args.mode = match value? {
                    "local" => NetworkMode::Local,
                    "public" => NetworkMode::Public,
                    _ => return Err("--network-mode: want local or public".into()),
                }
            }
            "--discv5-socket" => args.socket = Some(PathBuf::from(value?)),
            "--listen" => {
                let addr = value?.parse().map_err(|_| "--listen: want IP:PORT")?;
                listen = Some(addr);
            }
            "--attnets" => attnets = Some(indexes(flag, value?, ATTESTATION_SUBNET_COUNT)?),
            "--columns" => columns = Some(indexes(flag, value?, NUMBER_OF_COLUMNS)?),
            "--each-column" => each = Some(indexes(flag, value?, NUMBER_OF_COLUMNS)?),
            "--target" => args.target = number(flag, value?, 1, MAX_TARGET)?,
            "--min-peers" => min_peers = Some(number(flag, value?, 0, MAX_TARGET)?),
            "--min-per-column" => min_per_column = Some(number(flag, value?, 1, MAX_TARGET)?),
            "--deadline" => args.deadline = seconds(flag, value?)?,
            other => return Err(unknown_argument(other)),
        }
    }
    args.queries = match each {
        Some(_) if attnets.is_some() || columns.is_some() || min_peers.is_some() => {
            return Err("--each-column goes without --attnets, --columns and --min-peers".into())
        }
        Some(each) => (each.into_iter())
            .map(|column| Query {
                attnets: Vec::new(),
                columns: vec![column],
                min: min_per_column.unwrap_or(DEFAULT_MIN_PER_COLUMN),
            })
            .collect(),
        None if min_per_column.is_some() => {
            return Err("--min-per-column needs --each-column".into())
        }
        None if attnets.is_none() && columns.is_none() => {
            return Err("give --attnets, --columns or --each-column".into())
        }
        None => vec![Query {
            attnets: attnets.unwrap_or_default(),
            columns: columns.unwrap_or_default(),
            min: min_peers.unwrap_or(1),
        }],
    };
    if args.queries.iter().any(|q| q.min > args.target) {
        return Err("the minimum is more than --target".into());
    }
    if args.socket.is_some() {
        if !args.bootnodes.is_empty() || listen.is_some() {
            return Err(
                "--bootnode and --listen are for our own cl-discv5, not for the one at \
                        --discv5-socket"
                    .into(),
            );
        }
        if args.apis.is_empty() && args.network.is_none() {
            return Err("--discv5-socket needs the network: --api or --network".into());
        }
    } else if args.bootnodes.is_empty() && args.apis.is_empty() {
        return Err("give --bootnode, --api or --discv5-socket".into());
    }
    args.listen = listen.unwrap_or(args.listen);
    Ok(args)
}

/// What a returned record serves of a query, read from the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// Its node ID.
    pub node: [u8; 32],
    /// Its `attnets`: bit `i` is subnet `i`; 0 without the field.
    pub attnets: u64,
    /// Its `cgc`, as in the record: `None` without the field, 0 if it is empty.
    pub cgc: Option<u64>,
    /// The wanted attestation subnets it serves.
    pub matched_attnets: Vec<u8>,
    /// The wanted columns it serves.
    pub matched_columns: Vec<u8>,
}

impl Judged {
    /// The record `text` (`enr:…`) against `query`.
    ///
    /// # Errors
    ///
    /// It is no record, one of its consensus fields does not decode, or its `cgc` is more than
    /// `NUMBER_OF_CUSTODY_GROUPS`: it matches nothing.
    pub fn of(query: &Query, text: &str) -> Result<Self, String> {
        let enr: Enr = text.parse()?;
        let node = enr.node_id().raw();
        let fields = EnrFields::read(&enr).map_err(|e| format!("node {}: {e}", hex0x(&node)))?;
        let cgc = fields.cgc.unwrap_or(CUSTODY_REQUIREMENT);
        let custody = das::custody_columns(U256::from_be_bytes(node), cgc)
            .map_err(|e| format!("node {}: cgc {cgc}: {e}", hex0x(&node)))?;
        let serves = |subnet: &&u8| fields.attnets >> **subnet & 1 == 1;
        let has = |column: &&u8| custody.contains(&u64::from(**column));
        Ok(Self {
            node,
            attnets: fields.attnets,
            cgc: fields.cgc,
            matched_attnets: query.attnets.iter().filter(serves).copied().collect(),
            matched_columns: query.columns.iter().filter(has).copied().collect(),
        })
    }

    /// How many of the wanted subnets and columns it serves.
    #[must_use]
    pub fn overlap(&self) -> usize {
        self.matched_attnets.len() + self.matched_columns.len()
    }
}

impl std::fmt::Display for Judged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cgc = match self.cgc {
            None => format!("{CUSTODY_REQUIREMENT} (no field)"),
            Some(0) => "0 (empty field)".into(),
            Some(cgc) => cgc.to_string(),
        };
        write!(
            f,
            "node {}, ENR attnets {}, cgc {cgc}, matched attnets {} columns {}, overlap {}",
            hex0x(&self.node),
            hex0x(&self.attnets.to_le_bytes()),
            list(&self.matched_attnets),
            list(&self.matched_columns),
            self.overlap()
        )
    }
}

/// The first place in `overlaps` whose overlap is more than the one before it.
fn out_of_order(overlaps: &[usize]) -> Option<usize> {
    let rise = overlaps.windows(2).position(|pair| pair[1] > pair[0]);
    rise.map(|n| n + 1)
}

/// Judges one answer to `query`, the records in the order they came: one line per candidate, one
/// for the predicate and one for the ranking. Returns the node IDs of the records that match.
pub fn judge_answer(query: &Query, records: &[String], check: &mut Check) -> Vec<[u8; 32]> {
    let mut matching = Vec::new();
    let mut overlaps = Vec::with_capacity(records.len());
    for (n, record) in records.iter().enumerate() {
        let at = format!("{query}: candidate {}", n + 1);
        let overlap = match Judged::of(query, record) {
            Ok(judged) => {
                let overlap = judged.overlap();
                check.record(overlap > 0, format!("{at}: {judged}"));
                if overlap > 0 {
                    matching.push(judged.node);
                }
                overlap
            }
            Err(e) => {
                check.fail(format!("{at}: {e}"));
                0
            }
        };
        overlaps.push(overlap);
    }
    let stray = records.len() - matching.len();
    check.record(
        stray == 0,
        format!(
            "{query}: predicate: {} candidates, {stray} non-matching",
            records.len()
        ),
    );
    match out_of_order(&overlaps) {
        None => check.pass(format!(
            "{query}: ranking: overlaps {overlaps:?} never increase"
        )),
        Some(n) => check.fail(format!(
            "{query}: ranking: candidate {} has more overlap than the one before it: {overlaps:?}",
            n + 1
        )),
    }
    matching
}

/// What our side knows of the network.
struct Net {
    fork: ForkFields,
    link: Link,
}

/// A link for our own server and client when only a fork digest is known. Both ends have it, so
/// they agree, and `FindPeers` has no envelope that needs the schedule.
fn link_of(digest: ForkDigest) -> Result<Link, String> {
    let at = |epoch| ScheduledFork {
        version: [0; 4],
        epoch,
    };
    let schedule = ForkSchedule::new(at(0), at(network_config::FAR_FUTURE_EPOCH));
    let digests = DigestTable::new(vec![(0, ForkName::Fulu, digest)]);
    let hello = Hello {
        api_version: API_VERSION_V1,
        min_api_version: API_VERSION_V1,
        max_api_version: API_VERSION_V1,
        current_fork_digest: digest.to_vec(),
        spec_pin: Some(spec_pin()),
        ..Default::default()
    };
    Ok(Link::new::<Mainnet>(
        hello,
        API_VERSION_V1,
        schedule.map_err(|e| e.to_string())?,
        digests.map_err(|e| e.to_string())?,
    ))
}

/// The fork fields that every one of `bootnodes` has.
fn fork_of(bootnodes: &[Enr]) -> Result<ForkFields, String> {
    let mut fork: Option<ForkFields> = None;
    for enr in bootnodes {
        let node = hex0x(&enr.node_id().raw());
        let fields = EnrFields::read(enr).map_err(|e| format!("bootnode {node}: {e}"))?;
        match &fork {
            Some(fork) if fork.eth2.fork_digest != fields.eth2.fork_digest => {
                return Err(format!(
                    "bootnode {node} is on another fork digest than the first: give --network"
                ))
            }
            Some(_) => {}
            None => {
                fork = Some(ForkFields {
                    eth2: fields.eth2,
                    nfd: fields.nfd.unwrap_or(NO_NEXT_FORK_DIGEST),
                })
            }
        }
    }
    fork.ok_or_else(|| "no bootnode".into())
}

/// The pinned network `network`.
fn pinned(network: Network) -> Result<Devnet, String> {
    let genesis = network.genesis().ok_or("no pinned genesis")?;
    Devnet::new(network.embedded_config(), genesis)
}

/// The network, and the records of every `--api`'s node (none for `--discv5-socket`).
async fn network(args: &FindPeersArgs, check: &mut Check) -> Result<(Net, Vec<Enr>), String> {
    let mut net = args.network.map(pinned).transpose()?;
    let mut nodes = Vec::new();
    for (n, url) in args.apis.iter().enumerate() {
        let at = |e: String| format!("api {n}: {e}");
        let api = ProbeApi::new(url.clone(), DEFAULT_API_TIMEOUT);
        let genesis = api.genesis().await.map_err(|e| at(e.to_string()))?.genesis;
        let known = match net.take() {
            Some(known) => known,
            None => {
                let yaml = api.config_yaml().await.map_err(|e| at(e.to_string()))?;
                Devnet::new(yaml.as_bytes(), genesis).map_err(at)?
            }
        };
        if known.genesis() != genesis {
            return Err(at("its genesis is not that of the network".into()));
        }
        net = Some(known);
        if args.socket.is_none() {
            let identity = api.identity().await.map_err(|e| at(e.to_string()))?;
            nodes.push(identity.enr.parse::<Enr>().map_err(at)?);
        }
    }
    let (name, net) = match net {
        Some(net) => {
            let fork = net
                .fork_fields(system_ms())
                .map_err(|e| format!("our fork: {e}"))?;
            let link = Link::network(Arc::clone(net.network()), API_VERSION_V1);
            let link = link.map_err(|e| e.to_string())?;
            (net.config().config_name().to_owned(), Net { fork, link })
        }
        None => {
            let fork = fork_of(&args.bootnodes)?;
            let link = link_of(fork.eth2.fork_digest)?;
            ("that of the bootnodes".into(), Net { fork, link })
        }
    };
    check.pass(format!(
        "network {name}, fork digest {}",
        hex0x(&net.fork.eth2.fork_digest)
    ));
    Ok((net, nodes))
}

/// A `FindPeers` server, and what keeps it up if it is ours.
struct Server {
    client: DiscoveryServiceClient<Channel>,
    link: Link,
    _ours: Option<(JoinSet<()>, watch::Sender<bool>, tempfile::TempDir)>,
}

async fn connect(socket: &Path, uid: u32) -> Result<DiscoveryServiceClient<Channel>, String> {
    let channel = ipc::uds::connect_path(socket, uid).await;
    let channel = channel.map_err(|e| format!("cl-discv5 at {}: {e}", socket.display()))?;
    Ok(DiscoveryServiceClient::new(channel))
}

/// Our discv5 on the listen address of `args`, or on a free port of its IP if the port is 0.
async fn discv5(args: &FindPeersArgs, fork: &ForkFields) -> Result<(Discovery, Events), String> {
    let listen = args.listen;
    let ip = match listen.ip() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let mut attempt = 0;
    loop {
        attempt += 1;
        let port = match listen.port() {
            0 => (UdpSocket::bind(listen).and_then(|free| free.local_addr()))
                .map_err(|e| format!("a free UDP port on {}: {e}", listen.ip()))?
                .port(),
            port => port,
        };
        let key = CombinedKey::generate_secp256k1();
        let addr = LocalAddr {
            ip,
            tcp_port: port,
            udp_port: port,
            quic_port: DEFAULT_QUIC_PORT,
        };
        let enr = build_local_enr(&key, fork, CUSTODY_REQUIREMENT, &addr);
        let mut config = DiscoveryConfig::new(listen.ip(), args.mode);
        config.udp_port = port;
        config.query_timeout = args.query_timeout();
        let discovery = Discovery::new(enr.map_err(|e| e.to_string())?, key, &config);
        let mut discovery = discovery.map_err(|e| e.to_string())?;
        match discovery.start().await {
            Ok(events) => return Ok((discovery, events)),
            Err(_) if listen.port() == 0 && attempt < PORT_ATTEMPTS => {}
            Err(e) => return Err(format!("discv5 on {}:{port}: {e}", listen.ip())),
        }
    }
}

/// Starts our own server, with `records` as its boot nodes ([`Discovery::add_boot_node`]).
async fn serve(
    args: &FindPeersArgs,
    net: Net,
    records: &[Enr],
    check: &mut Check,
) -> Result<Server, String> {
    let (discovery, mut events) = discv5(args, &net.fork).await?;
    let mut refused = String::new();
    let mut added = 0;
    for enr in records {
        match discovery.add_boot_node(enr.clone()) {
            Ok(()) => added += 1,
            Err(e) => refused += &format!("; node {}: {e}", hex0x(&enr.node_id().raw())),
        }
    }
    check.record(
        added > 0,
        format!(
            "our cl-discv5 ({:?} mode): {added} of {} bootnodes in the routing table{refused}",
            args.mode,
            records.len()
        ),
    );
    let dir = tempfile::tempdir().map_err(|e| format!("a directory for the socket: {e}"))?;
    let socket = dir.path().join("discv5.sock");
    let listener = tokio::net::UnixListener::bind(&socket).map_err(|e| format!("socket: {e}"))?;
    let (stop, stopped) = watch::channel(false);
    let second = || u64::try_from(system_ms() / 1000).unwrap_or(0);
    let server = DiscoveryServer::new(
        net.link.clone(),
        Arc::new(discovery),
        PeerFeed::default(),
        stopped,
        Arc::new(second),
    );
    let routes = tonic::service::Routes::new(server.into_service());
    let mut tasks = JoinSet::new();
    // Each event read also evicts the table record that it names, if that fails the rules.
    tasks.spawn(async move { while events.next().await.is_some() {} });
    tasks.spawn(async move {
        let _ = ipc::stub::serve_uds(listener, routes, std::future::pending()).await;
    });
    Ok(Server {
        client: connect(&socket, ipc::uds::Ownership::current().uid).await?,
        link: net.link,
        _ours: Some((tasks, stop, dir)),
    })
}

/// The server of `args`, ours or the one at `--discv5-socket`.
async fn server(args: &FindPeersArgs, check: &mut Check) -> Result<Server, String> {
    let (net, nodes) = network(args, check).await?;
    let Some(socket) = &args.socket else {
        let mut records = args.bootnodes.clone();
        records.extend(nodes);
        return serve(args, net, &records, check).await;
    };
    // A service binds its socket as itself, so the owner of the file is who must answer.
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    let client = connect(socket, meta.uid()).await?;
    check.pass(format!(
        "cl-discv5 at {}, uid {}",
        socket.display(),
        meta.uid()
    ));
    Ok(Server {
        client,
        link: net.link,
        _ours: None,
    })
}

/// One `FindPeers` call: the records of its answer, in order.
async fn ask(
    mut client: DiscoveryServiceClient<Channel>,
    link: &Link,
    query: &Query,
    target: usize,
    left: Duration,
) -> Result<Vec<String>, String> {
    let mut request = tonic::Request::new(pb::FindPeersRequest {
        attnets: query.attnets.iter().copied().map(u32::from).collect(),
        custody_columns: query.columns.iter().copied().map(u64::from).collect(),
        target: u32::try_from(target).unwrap_or(u32::MAX),
        hello: Some(link.local()),
        ..Default::default()
    });
    request.set_timeout(left);
    let answer = async {
        let stream = client.find_peers(request).await;
        let stream = stream.map_err(|e| format!("{:?}: {}", e.code(), e.message()))?;
        let stream = Inbound::from_server(stream.into_inner());
        let mut stream = link.open(stream).await.map_err(|e| e.to_string())?;
        let mut records = Vec::new();
        while let Some(frame) = stream.body().await.map_err(|e| e.to_string())? {
            let enr = frame.body.candidate.and_then(|candidate| candidate.enr);
            records.push(enr.map(|enr| enr.text).unwrap_or_default());
        }
        Ok(records)
    };
    let answered = tokio::time::timeout(left, answer).await;
    answered.unwrap_or_else(|_| Err("no answer in time".into()))
}

/// A query and what its answers gave so far.
struct Asked<'a> {
    query: &'a Query,
    check: Check,
    last: Option<Vec<String>>,
    error: Option<String>,
    found: BTreeSet<[u8; 32]>,
    /// When it had the candidates it needs.
    met: Option<Duration>,
}

impl<'a> Asked<'a> {
    fn new(query: &'a Query) -> Self {
        Self {
            query,
            check: Check::new(NAME),
            last: None,
            error: None,
            found: BTreeSet::new(),
            met: None,
        }
    }

    /// Takes the answer that came `at` after the start.
    fn take(&mut self, answer: Result<Vec<String>, String>, at: Duration) {
        match answer {
            Ok(records) if self.last.as_ref() == Some(&records) => {}
            Ok(records) => {
                self.found
                    .extend(judge_answer(self.query, &records, &mut self.check));
                self.last = Some(records);
            }
            Err(e) => self.error = Some(e),
        }
        if self.last.is_some() && self.found.len() >= self.query.min {
            self.met.get_or_insert(at);
        }
    }

    /// Adds the line of the minimum, and gives the lines.
    fn end(mut self, deadline: Duration) -> Check {
        let when = match (self.met, &self.error) {
            (Some(at), _) => format!("after {:.1} s", at.as_secs_f64()),
            (None, Some(e)) => format!("not within {} s; last error: {e}", deadline.as_secs()),
            (None, None) => format!("not within {} s", deadline.as_secs()),
        };
        let found = self.found.len();
        self.check.record(
            self.met.is_some(),
            format!(
                "{}: minimum: {found} distinct matching candidates, want at least {}, {when}",
                self.query, self.query.min
            ),
        );
        self.check
    }
}

/// Asks `server` for every query of `args` until each has its candidates, or the deadline is over.
async fn find(args: &FindPeersArgs, server: &Server) -> Check {
    let start = Instant::now();
    let left = || args.deadline.saturating_sub(start.elapsed());
    let mut asked: Vec<Asked<'_>> = args.queries.iter().map(Asked::new).collect();
    while !left().is_zero() && asked.iter().any(|a| a.met.is_none()) {
        let mut answers = stream::iter(asked.iter_mut().filter(|a| a.met.is_none()))
            .map(|asked| async {
                let client = server.client.clone();
                // A query that waited for its turn until the deadline is not asked.
                if !left().is_zero() {
                    let answer = ask(client, &server.link, asked.query, args.target, left()).await;
                    asked.take(answer, start.elapsed());
                }
            })
            .buffer_unordered(MAX_CONCURRENT_LOOKUPS);
        while answers.next().await.is_some() {}
        drop(answers);
        tokio::time::sleep(ROUND_PAUSE.min(left())).await;
    }
    let mut check = Check::new(NAME);
    for line in asked
        .into_iter()
        .flat_map(|a| a.end(args.deadline).lines().to_vec())
    {
        check.record(line.pass, line.detail);
    }
    check
}

/// The whole subcommand: the `setup` check, then the `find-peers` check if the setup passed.
pub async fn run(args: &FindPeersArgs) -> Vec<Check> {
    let mut setup = Check::new("setup");
    match server(args, &mut setup).await {
        Ok(server) if setup.passed() => vec![setup, find(args, &server).await],
        Ok(_) => vec![setup],
        Err(e) => {
            setup.fail(e);
            vec![setup]
        }
    }
}

#[cfg(test)]
mod tests;

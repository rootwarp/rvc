//! The `cl-p2p` and `cl-discv5` processes together across a restart (ARCH §10, warm restart).
//!
//! The two programs are the test builds of this crate (`bn-e2e-cl-p2p`, `bn-e2e-cl-discv5`): the code of
//! the two services, each with a config that the test user owns. They have one node key, one network
//! directory and a state directory each. cl-chain is its servers in this test process, at genesis, as in
//! `crates/bn/cl-p2p/tests/service.rs`.
//!
//! A peer ([`Peer`]) is the swarm of cl-p2p with gossipsub in this process, and a discv5 node with the
//! same key. Its record names the TCP port where the swarm listens. A peer dials nobody, and cl-p2p has
//! no static peer: it dials only what cl-discv5 gives it over `WatchPeers`.
//!
//! Each wait of the test ends at one deadline ([`LIMIT`]), and each port is one that the system chose.
//! The UDP port of cl-discv5 is in its config, so it is chosen before the start. If another process
//! takes it first, the start is tried again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::core::queue;
use cl_chain::da::custody::{Advertise, Custody, EnrCgc, EnrError};
use cl_chain::gossip::subscriptions::{Backbone, Subscriptions, Told};
use cl_chain::gossip::{Dispatch, GossipServer};
use cl_chain::import::service::ImportServer;
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::reqresp::{
    ChainStatus, ColumnServer, ReqRespServer, ServeBudget, StatusLookup, WallClock,
};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use cl_chain::ChainStub;
use cl_chain_columns::ColumnWriter;
use cl_discv5::enr::{build_local_enr, quic4, CombinedKey, Enr, EnrFields, LocalAddr};
use cl_discv5::service::{Discovery, DiscoveryConfig, Events};
use consensus_types::primitives::U256;
use consensus_types::Minimal;
use ethswarm_proto::chain::GetStatusResponse;
use ethswarm_proto::common::Checkpoint;
use ethswarm_proto::discv5 as pb;
use ethswarm_proto::verify::BlsSet;
use ipc::testkit::devnet::{
    devnet_genesis_state, write_network_file, DEVNET_GENESIS, KURTOSIS_CONFIG,
};
use libp2p::futures::StreamExt as _;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use libp2p::PeerId;
use network_config::ChainConfig;
use pb::discovery_service_client::DiscoveryServiceClient;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use tokio::sync::watch;
use tokio::time::{sleep, timeout_at, Instant};
use tonic::transport::Channel;

const CL_P2P: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-p2p");
const CL_DISCV5: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-discv5");
const TOPICS: &str = include_str!("../../../bn/cl-p2p/gossip-topics.toml");

/// The node key of the two processes.
const SECRET: [u8; 32] = [0x42; 32];

/// The peers: the mesh of a topic is full with [`cl_p2p::gossip::config::MESH_N_LOW`] of them. Two
/// more, because a dial that fails is tried again only after 60 s.
const PEERS: usize = 8;

/// The one deadline of the test, from its start. nextest stops a test after 300 s.
const LIMIT: Duration = Duration::from_secs(150);

/// ARCH §10: after a restart the node is back in every mesh within this time.
const BACK_IN_MESH: Duration = Duration::from_secs(60);

/// How often a start is tried again with a new UDP port.
const PORT_TRIES: usize = 5;

/// The pause between two looks at a state that another process changes.
const LOOK: Duration = Duration::from_millis(50);

fn me() -> (u32, u32) {
    let current = ipc::uds::Ownership::current();
    (current.uid, current.gid)
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A UDP port of the loopback address that the system chose and that was free just now.
fn free_udp_port() -> u16 {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.local_addr().unwrap().port()
}

fn network_yaml() -> String {
    format!("{KURTOSIS_CONFIG}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n")
}

fn network() -> ChainNetwork {
    let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
    ChainNetwork::new("bn-e2e/test", config, DEVNET_GENESIS).unwrap()
}

/// The libp2p key of [`SECRET`].
fn our_key() -> Keypair {
    let mut secret = SECRET;
    let key = libp2p::identity::secp256k1::SecretKey::try_from_bytes(&mut secret).unwrap();
    Keypair::from(libp2p::identity::secp256k1::Keypair::from(key))
}

/// A process of the test: killed and reaped however the test ends, its stderr read as it comes.
struct Service {
    name: &'static str,
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    reader: std::thread::JoinHandle<()>,
}

impl Service {
    fn spawn(name: &'static str, mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let mut pipe = child.stderr.take().unwrap();
        let sink = Arc::clone(&stderr);
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            name,
            child,
            stderr,
            reader,
        }
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    /// The exit code, once the process has ended and its stderr is read to the end: the process
    /// can end before the reader has its last lines, and [`Self::log`] then misses them.
    fn ended(&mut self) -> Option<Option<i32>> {
        let status = self.child.try_wait().unwrap()?;
        self.reader.is_finished().then(|| status.code())
    }

    /// SIGTERM, and a clean end before `by`.
    async fn stop(mut self, by: Instant) {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        loop {
            if let Some(code) = self.ended() {
                assert_eq!(code, Some(0), "{}:\n{}", self.name, self.log());
                return;
            }
            let name = self.name;
            assert!(Instant::now() < by, "{name} did not end:\n{}", self.log());
            sleep(LOOK).await;
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The files of the two services, and the socket of cl-chain, on a path the owner walk accepts.
struct Host {
    dir: tempfile::TempDir,
    credentials: PathBuf,
    chain_socket: PathBuf,
    discv5_socket: PathBuf,
    _sealed: Sealed,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        let net = root.join("network");
        mkdir(&net, 0o755);
        write_network_file(net.join("config.yaml"), network_yaml());
        write_network_file(net.join("genesis.ssz"), devnet_genesis_state(64));
        mkdir(&root.join("run"), 0o755);
        for private in [
            "chain",
            "columns",
            "p2p-state",
            "discv5-state",
            "credentials",
        ] {
            mkdir(&root.join(private), 0o700);
        }
        let credentials = root.join("credentials");
        let key = credentials.join(node_key::CREDENTIAL);
        (std::fs::File::create(&key).unwrap())
            .write_all(&SECRET)
            .unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let topics = root.join("gossip-topics.toml");
        write_read_only(&topics, TOPICS);
        let chain_socket = root.join("chain/cl-chain.sock");
        let discv5_socket = root.join("run/cl-discv5/cl-discv5.sock");
        let common = format!(
            "network_dir = \"{}\"\ndrain_timeout_ms = {}\n\n[socket]\nroot = \"{}\"\ngroup = {gid}\n\n",
            net.display(),
            LIMIT.as_millis(),
            root.join("run").display(),
        );
        let p2p = format!(
            "{common}[callers]\ncl-sync = {uid}\n\n[methods]\n\
             \"/ethswarm.p2p.v1.NetworkService/ListPeers\" = [\"cl-sync\"]\n\n\
             [p2p]\nmode = \"local\"\nlisten = [\"/ip4/127.0.0.1/tcp/0\"]\n\
             chain_socket = \"{}\"\nchain_uid = {uid}\ndiscv5_socket = \"{}\"\ndiscv5_uid = {uid}\n\
             gossip_topics = \"{}\"\nstate_dir = \"{}\"\nchain_wait_ms = 30000\n",
            chain_socket.display(),
            discv5_socket.display(),
            topics.display(),
            root.join("p2p-state").display(),
        );
        write_read_only(
            &root.join("cl-p2p.toml"),
            &format!("metrics_port = 9101\n{p2p}"),
        );
        let methods = [
            "WatchPeers",
            "GetLocalEnr",
            "FindPeers",
            "UpdateEnr",
            "SetBannedNodes",
        ]
        .map(|m| format!("\"/ethswarm.discv5.v1.DiscoveryService/{m}\" = [\"cl-p2p\"]\n"))
        .concat();
        let discv5 = format!(
            "{common}[callers]\ncl-p2p = {uid}\n\n[methods]\n{methods}\n\
             [discv5]\nmode = \"local\"\nlisten_ip = \"127.0.0.1\"\nudp_port = {}\n\
             enr_ip = \"127.0.0.1\"\ntcp_port = 9000\nstate_dir = \"{}\"\n",
            free_udp_port(),
            root.join("discv5-state").display(),
        );
        write_read_only(
            &root.join("cl-discv5.toml"),
            &format!("metrics_port = 9103\n{discv5}"),
        );
        let sealed = Sealed::new(root);
        Self {
            credentials,
            chain_socket,
            discv5_socket,
            _sealed: sealed,
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn start(&self, name: &'static str, program: &str, config_env: &str) -> Service {
        let mut command = Command::new(program);
        command
            .env(config_env, self.path(&format!("{name}.toml")))
            .env(node_key::CREDENTIALS_DIRECTORY, &self.credentials);
        Service::spawn(name, command)
    }

    /// cl-discv5 and a channel to it once it serves. `None` if it ended because another process
    /// has its UDP port: discv5 binds the port before the socket is served.
    async fn start_discv5(&self, by: Instant) -> Option<(Service, Channel)> {
        let mut child = self.start("cl-discv5", CL_DISCV5, cl_discv5::process::TEST_CONFIG_ENV);
        loop {
            if let Ok(channel) = ipc::uds::connect_path(&self.discv5_socket, me().0).await {
                return Some((child, channel));
            }
            if let Some(code) = child.ended() {
                let log = child.log();
                assert!(log.contains("AddrInUse"), "ended with {code:?}:\n{log}");
                return None;
            }
            assert!(
                Instant::now() < by,
                "cl-discv5 never served:\n{}",
                child.log()
            );
            sleep(LOOK).await;
        }
    }

    /// cl-p2p, and its `/metrics` address once it is ready.
    async fn start_p2p(&self, by: Instant) -> (Service, String) {
        let mut child = self.start("cl-p2p", CL_P2P, cl_p2p::service::TEST_CONFIG_ENV);
        loop {
            let log = child.log();
            let ready = log.lines().find(|l| l.contains(r#""message":"ready""#));
            let field = ready.and_then(|l| l.split_once(r#""metrics":""#));
            if let Some((addr, _)) = field.and_then(|(_, rest)| rest.split_once('"')) {
                return (child, addr.to_owned());
            }
            if let Some(code) = child.ended() {
                panic!("cl-p2p ended with {code:?} before it was ready:\n{log}");
            }
            assert!(Instant::now() < by, "cl-p2p never ready:\n{log}");
            sleep(LOOK).await;
        }
    }
}

/// A host whose cl-discv5 serves. The config of a host names a UDP port that was free when the
/// host was made. If another process has the port at the start, a new host is tried.
async fn host_with_discv5(by: Instant) -> (Host, Service, Channel) {
    for _ in 0..PORT_TRIES {
        let host = Host::new();
        if let Some((child, channel)) = host.start_discv5(by).await {
            return (host, child, channel);
        }
    }
    panic!("no free UDP port in {PORT_TRIES} starts");
}

/// cl-verify is down.
struct NoVerify;

impl BlsVerifier for NoVerify {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        BlsOutcome::NoVerdict("cl-verify is down".into())
    }
}

/// cl-chain is at genesis. Without a Status, cl-p2p takes cl-chain for down and leaves the topics.
struct AtGenesis;

impl ChainStatus for AtGenesis {
    fn status(&self) -> StatusLookup<'_> {
        Box::pin(std::future::ready(Ok(GetStatusResponse {
            fork_digest: vec![0; 4],
            finalized: Some(Checkpoint {
                epoch: 0,
                root: vec![0; 32],
            }),
            head_root: vec![1; 32],
            head_slot: 0,
            earliest_available_slot: 0,
        })))
    }
}

/// The record of the custody group count is not under test here.
#[derive(Debug)]
struct NoEnr;

impl EnrCgc for NoEnr {
    fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
        Ok(())
    }
}

/// What the custody record of a node ID tells peers, as node mode of cl-chain names it.
#[derive(Debug)]
struct Subnets(Arc<Custody<Arc<ColumnWriter>, NoEnr>>, U256);

impl Backbone for Subnets {
    fn at(&self, epoch: u64) -> Option<Told> {
        let record = self.0.rotate_attnets::<Minimal>(epoch);
        Some(Told::new(&record, self.1))
    }
}

/// The servers of cl-chain for the node of [`SECRET`], on the socket of `host` until the task ends.
fn chain(host: &Host) -> tokio::task::JoinHandle<()> {
    let node_id = cl_p2p::service::node_id(&our_key()).unwrap();
    let net = network();
    let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
    let (stop, stopped) = watch::channel(false);
    let (core, items) = queue::<Minimal>(8);

    let store = Arc::new(ColumnWriter::open_seeded(host.path("columns")).unwrap());
    let custody = Custody::open(Arc::clone(&store), NoEnr, node_id, Advertise::default(), 0);
    let custody = Arc::new(custody.unwrap());
    let clock = WallClock::new(net.params()).unwrap();
    let columns = ColumnServer::new(store, node_id, Arc::new(clock), ServeBudget::default());
    let columns = Arc::new(columns.following(Arc::default()));
    let req_resp = ReqRespServer::new(link.clone(), columns).serving_status(Arc::new(AtGenesis));

    let backbone = Arc::new(Subnets(custody, node_id));
    let subscriptions = Subscriptions::new(&net, Vec::new()).with_backbone(backbone);
    let schedule = *net.config().fork_schedule();
    let dispatch = Dispatch::new(core.clone(), Arc::new(NoVerify), schedule);
    let gossip = GossipServer::new(link.clone(), dispatch, stopped.clone())
        .with_subscriptions(subscriptions, Arc::new(system_ms));
    let imports = ImportServer::new(link.clone(), core, stopped);
    let routes = ChainStub::new(link)
        .serving(req_resp)
        .services_of_node(imports, gossip)
        .into_routes();
    let listener = tokio::net::UnixListener::bind(&host.chain_socket).unwrap();
    tokio::spawn(async move {
        let _stop = stop;
        tokio::select! {
            _ = ipc::stub::serve_uds(listener, routes, std::future::pending()) => {}
            _ = items.ignore_until(std::future::pending(), "no chain yet") => {}
        }
    })
}

/// The `/metrics` text of the service at `addr`. `None` if it does not answer before `by`.
async fn scrape(addr: &str, by: Instant) -> Option<String> {
    let addr = addr.to_owned();
    let left = by.saturating_duration_since(Instant::now());
    let read = tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect_timeout(&addr.parse().ok()?, left).ok()?;
        stream.set_read_timeout(Some(left)).ok()?;
        stream.set_write_timeout(Some(left)).ok()?;
        let request = b"GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n";
        stream.write_all(request).ok()?;
        let mut out = String::new();
        stream.read_to_string(&mut out).ok()?;
        Some(out)
    });
    read.await.unwrap()
}

/// The value of each topic in the lines of the gauge `name` in the `/metrics` text of cl-p2p. The
/// lines of one topic are added: `mesh_peer_counts` has one for each kind of peer.
fn per_topic(metrics: &str, name: &str) -> BTreeMap<String, u64> {
    let mut values = BTreeMap::new();
    for line in metrics.lines() {
        let labels = line.strip_prefix(name).and_then(|l| l.strip_prefix('{'));
        let topic = labels.and_then(|l| l.split('"').find(|s| s.starts_with("/eth2/")));
        let value = line.rsplit(' ').next().and_then(|n| n.parse::<u64>().ok());
        if let (Some(topic), Some(value)) = (topic, value) {
            *values.entry(topic.to_owned()).or_default() += value;
        }
    }
    values
}

/// The topics that cl-p2p is subscribed to now, with the mesh size of each.
fn meshes(metrics: &str) -> BTreeMap<String, u64> {
    let sizes = per_topic(metrics, "mesh_peer_counts");
    let subscribed = per_topic(metrics, "topic_subscription_status").into_iter();
    subscribed
        .filter(|(_, subscribed)| *subscribed == 1)
        .map(|(topic, _)| {
            let size = sizes.get(&topic).copied().unwrap_or(0);
            (topic, size)
        })
        .collect()
}

/// Looks at the `/metrics` of cl-p2p at `addr` until `done` gives a value for its meshes. At `by`
/// without one, the test fails with `what`, the meshes of the last look and the log of `child`.
async fn meshes_until<T>(
    addr: &str,
    child: &Service,
    by: Instant,
    what: &str,
    done: impl Fn(&BTreeMap<String, u64>) -> Option<T>,
) -> T {
    let mut last = None;
    loop {
        // A look that got no answer keeps the meshes of the one before.
        last = scrape(addr, by).await.map(|text| meshes(&text)).or(last);
        if let Some(value) = last.as_ref().and_then(&done) {
            return value;
        }
        let log = child.log();
        assert!(Instant::now() < by, "{what}: {last:#?}\n{log}");
        sleep(LOOK).await;
    }
}

/// The topics of cl-p2p once it is in the mesh of each with [`cl_p2p::gossip::config::MESH_N_LOW`]
/// peers, the blocks among them.
fn in_every_mesh(meshes: &BTreeMap<String, u64>) -> Option<BTreeSet<String>> {
    let low = cl_p2p::gossip::config::MESH_N_LOW as u64;
    let blocks = meshes
        .keys()
        .any(|t| t.ends_with("/beacon_block/ssz_snappy"));
    let full = blocks && meshes.values().all(|size| *size >= low);
    full.then(|| meshes.keys().cloned().collect())
}

/// A peer of cl-p2p: the swarm of that crate with gossipsub on the topics, the Status of
/// [`AtGenesis`] and a TCP port that the system chose, and a discv5 node with the same key whose
/// record names that port. It dials nobody.
struct Peer {
    id: PeerId,
    record: String,
    /// `None` once the discv5 node is stopped. The swarm runs on.
    discovery: Option<(Discovery, Events)>,
    swarm: tokio::task::JoinHandle<()>,
}

impl Peer {
    /// A peer on `topics`, its record on the fork of the record `service`.
    async fn start(topics: &[String], service: &Enr) -> Self {
        use cl_p2p::gossip::{GossipConfig, IgnoreAll};
        use cl_p2p::testkit::{control, control_config};
        use cl_p2p::transport::{
            build_swarm_with_gossip, MuxerBudget, SwarmConfig, TransportMetrics,
        };
        use consensus_types::caps::NetworkCaps;
        use p2p_wire::gossip::{GossipTopic, TopicCaps};
        use p2p_wire::rpc::messages::StatusV2;

        let key = libp2p::identity::secp256k1::Keypair::generate();
        let secret = key.secret().to_bytes();
        let key = Keypair::from(key);
        let id = key.public().to_peer_id();
        let mut registry = prometheus_client::registry::Registry::default();
        let transport = TransportMetrics::register(&mut registry);
        let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
        cfg.listen_addrs = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
        cfg.idle_connection_timeout = LIMIT;
        let topics: Vec<GossipTopic> = topics.iter().map(|t| t.parse().unwrap()).collect();
        let caps = TopicCaps::gloas::<Minimal>(&NetworkCaps::from_blob_schedule(21, &[]));
        let gossip_cfg = GossipConfig::new(topics, caps, Duration::from_secs(60));
        let gossip = IgnoreAll::new(&gossip_cfg, &mut registry).unwrap();
        let status = StatusV2 {
            fork_digest: [0; 4],
            finalized_root: [0; 32].into(),
            finalized_epoch: 0,
            head_root: [1; 32].into(),
            head_slot: 0,
            earliest_available_slot: 0,
        };
        let (req_resp, _) = control(&mut registry, control_config(Some(status)));
        let mut swarm = build_swarm_with_gossip(key, &cfg, req_resp, gossip).unwrap();
        let (port_tx, port_rx) = tokio::sync::oneshot::channel();
        let swarm = tokio::spawn(async move {
            let mut told = Some(port_tx);
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    let tcp = address.iter().find_map(|part| match part {
                        libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
                        _ => None,
                    });
                    if let (Some(tx), Some(port)) = (told.take(), tcp) {
                        let _ = tx.send(port);
                    }
                }
            }
        });
        let tcp_port = port_rx.await.unwrap();
        let (discovery, events) = Self::discv5(secret, tcp_port, service).await;
        Self {
            id,
            record: discovery.local_enr().to_base64(),
            discovery: Some((discovery, events)),
            swarm,
        }
    }

    /// A started discv5 node with the key `secret`. Its record is on the fork of `service` and
    /// names `tcp_port`, and no QUIC port: the swarm listens on TCP only.
    async fn discv5(secret: [u8; 32], tcp_port: u16, service: &Enr) -> (Discovery, Events) {
        let fields = EnrFields::read(service).unwrap();
        let fork = p2p_wire::enr::ForkFields {
            eth2: fields.eth2,
            nfd: fields.nfd.unwrap(),
        };
        let loopback = Ipv4Addr::LOCALHOST;
        let mut config = DiscoveryConfig::new(loopback.into(), p2p_wire::ip::NetworkMode::Local);
        let mut refused = String::new();
        for _ in 0..PORT_TRIES {
            let key = CombinedKey::secp256k1_from_bytes(&mut secret.clone()).unwrap();
            config.udp_port = free_udp_port();
            let addr = LocalAddr {
                tcp_port,
                udp_port: config.udp_port,
                ..LocalAddr::new(loopback)
            };
            let mut enr = build_local_enr(&key, &fork, 4, &addr).unwrap();
            let none = std::iter::empty::<(&str, &[u8])>();
            enr.remove_insert(std::iter::once("quic"), none, &key)
                .unwrap();
            assert_eq!((enr.tcp4(), quic4(&enr)), (Some(tcp_port), None));
            let mut discovery = Discovery::new(enr, key, &config).unwrap();
            match discovery.start().await {
                Ok(events) => return (discovery, events),
                Err(e) => refused = e.to_string(),
            }
            assert!(refused.contains("AddrInUse"), "{refused}");
        }
        panic!("no free UDP port in {PORT_TRIES} starts: {refused}");
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.swarm.abort();
    }
}

/// The local record of the cl-discv5 behind `channel`.
async fn local_record(channel: Channel, by: Instant) -> Enr {
    let mut client = DiscoveryServiceClient::new(channel);
    let record = client.get_local_enr(pb::GetLocalEnrRequest {});
    let record = timeout_at(by, record).await.expect("the record in time");
    (record.unwrap().into_inner().enr.unwrap().text)
        .parse()
        .unwrap()
}

/// Waits until a `WatchPeers` stream of `discv5`, the cl-discv5 behind `channel`, gave the record
/// of each of `peers`: a record of its routing table at the open of the stream, or one that
/// discv5 reports after it. The discv5 node of each peer has the record `service` of that
/// cl-discv5 and asks it until then, so that the service takes the record of the peer.
async fn the_service_names(
    peers: &[Peer],
    service: &Enr,
    (discv5, channel): (&Service, Channel),
    by: Instant,
) {
    let nodes = peers.iter().filter_map(|peer| peer.discovery.as_ref());
    let nodes: Vec<&Discovery> = nodes.map(|(discovery, _)| discovery).collect();
    for node in &nodes {
        node.add_enr(service.clone()).unwrap();
    }
    let hello = chain_link::<Minimal>(&network(), system_ms()).unwrap();
    let hello = Some(hello.local());
    let mut client = DiscoveryServiceClient::new(channel);
    let opened = client.watch_peers(pb::WatchPeersRequest { hello });
    let opened = timeout_at(by, opened).await.expect("the stream in time");
    let mut stream = opened.unwrap().into_inner();
    let mut missing: BTreeSet<&str> = peers.iter().map(|peer| peer.record.as_str()).collect();
    let named = async {
        while !missing.is_empty() {
            let response = stream.message().await.unwrap().expect("the stream goes on");
            if let Some(pb::watch_peers_response::Frame::Body(body)) = response.frame {
                let record = body.candidate.and_then(|candidate| candidate.enr);
                missing.remove(record.map(|enr| enr.text).unwrap_or_default().as_str());
            }
        }
    };
    let asks = async {
        loop {
            for node in &nodes {
                let _ = node.find_peers(service.node_id(), 1).await;
            }
            sleep(LOOK).await;
        }
    };
    let all = timeout_at(by, async {
        tokio::select! {
            () = named => true,
            () = asks => false,
        }
    });
    if all.await != Ok(true) {
        let log = discv5.log();
        panic!(
            "cl-discv5 never named {} of the peers:\n{log}",
            missing.len()
        );
    }
}

/// ARCH §10, warm restart, with both processes: after a stop and a new start of `cl-discv5` and
/// `cl-p2p` on their state directories, cl-p2p is back in every gossip mesh within 60 s, and the
/// peers come from the saved routing table of cl-discv5 (`table.enrs`), over `WatchPeers`, to
/// the dials of cl-p2p.
///
/// The first run: the discv5 node of each peer finds cl-discv5, cl-discv5 gives the record to
/// cl-p2p, and cl-p2p dials the TCP port of the record. Before the second run the discv5 nodes of
/// the peers stop for good, and the peer DB of cl-p2p is taken away. Nothing on the network names
/// a peer any more, and cl-p2p has no address of its own. So the second run has the peers only
/// from `table.enrs`.
///
/// The test waits on the wall clock, which AGENTS.md does not allow for other tests: the two
/// clocks are those of other processes. No wait is a fixed sleep. Each one looks for a state
/// until [`LIMIT`] from the start, so the test ends far below the 300 s of nextest.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_of_cl_p2p_and_cl_discv5_is_back_in_every_mesh_from_the_saved_table() {
    let start = Instant::now();
    let by = start + LIMIT;
    let (host, discv5, channel) = host_with_discv5(by).await;
    let _chain = chain(&host);
    let (p2p, metrics) = host.start_p2p(by).await;

    // The peers have the topics of cl-p2p, and each attestation subnet of its fork digest: the
    // two subnets of a node change with the epoch.
    let subscribed = |meshes: &BTreeMap<String, u64>| {
        let blocks = meshes
            .keys()
            .find_map(|t| t.strip_suffix("beacon_block/ssz_snappy"));
        blocks.map(|digest| {
            (
                digest.to_owned(),
                meshes.keys().cloned().collect::<Vec<_>>(),
            )
        })
    };
    let (digest, mut topics) =
        meshes_until(&metrics, &p2p, by, "no topic of the blocks", subscribed).await;
    for subnet in 0..p2p_wire::gossip::topic::ATTESTATION_SUBNET_COUNT {
        topics.push(format!("{digest}beacon_attestation_{subnet}/ssz_snappy"));
    }
    topics.sort();
    topics.dedup();
    let service = local_record(channel.clone(), by).await;
    let mut peers = Vec::new();
    for _ in 0..PEERS {
        peers.push(Peer::start(&topics, &service).await);
    }

    the_service_names(&peers, &service, (&discv5, channel), by).await;
    let first = meshes_until(
        &metrics,
        &p2p,
        by,
        "the first run never meshed",
        in_every_mesh,
    )
    .await;
    let first_run = start.elapsed();
    assert!(
        p2p.log().contains("watching cl-discv5's peers"),
        "{}",
        p2p.log()
    );

    p2p.stop(by).await;
    discv5.stop(by).await;
    for peer in &mut peers {
        peer.discovery = None;
    }
    let saved = cl_discv5::persist::load_table(&host.path("discv5-state")).unwrap();
    let saved: BTreeSet<String> = saved.iter().map(Enr::to_base64).collect();
    for peer in &peers {
        assert!(
            saved.contains(&peer.record),
            "the table file has no {}",
            peer.id
        );
    }
    // cl-p2p wrote the peers of the first run at its stop. Without that file, only cl-discv5 can
    // give it an address.
    let peer_db = cl_p2p::persist::PeerDb::new(&host.path("p2p-state"));
    std::fs::remove_file(peer_db.path()).expect("cl-p2p wrote its peer DB at the stop");

    // The record keeps its UDP port, so the port stays the one of the config: while another
    // process has it, the start is tried again.
    let restart = Instant::now();
    let back_by = by.min(restart + BACK_IN_MESH);
    let (_discv5, _channel) = loop {
        if let Some(started) = host.start_discv5(back_by).await {
            break started;
        }
        assert!(Instant::now() < back_by, "the UDP port stays taken");
        sleep(LOOK).await;
    };
    let (p2p, metrics) = host.start_p2p(back_by).await;
    let what = "the restart is not in every mesh within 60 s";
    let again = meshes_until(&metrics, &p2p, back_by, what, in_every_mesh).await;
    let back = restart.elapsed();
    assert_eq!(again, first, "the topics of the two runs");
    assert!(back <= BACK_IN_MESH, "{back:?}");
    eprintln!(
        "every mesh of {} topics: the first run after {first_run:?}, the restart after {back:?}, \
         the test {:?}",
        again.len(),
        start.elapsed()
    );
}

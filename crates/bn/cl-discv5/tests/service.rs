//! The `cl-discv5` process as its unit runs it: no argument, its config file, its socket, and a
//! clean stop on SIGTERM.
//!
//! - `cl-discv5` itself: an argument is a usage error (exit 64).
//! - `cl-discv5-test` (the same code, its config from `$CL_DISCV5_TEST_CONFIG`, owned by the
//!   test user): discv5 on a loopback UDP port in local mode, `WatchPeers`, `GetLocalEnr` and
//!   `FindPeers` on its socket behind its ACL (a `FindPeers` with no peer to find: our hello,
//!   then the end of the stream). On SIGTERM the open `WatchPeers` stream ends, the socket
//!   drains and is removed, and the process exits 0. Its log names its node ID and never the
//!   key.
//! - A restart on the same state directory: the new process has the routing table of the old one,
//!   and its local record is the one that `UpdateEnr` gave before the stop, with the raised `seq`.
//! - The lookup targets (#2135): a peer that only the boot node of the config knows, at log2
//!   distance 242 from it, comes in an answer of `FindPeers` within two rounds of its lookups, and
//!   to a watcher of the peers through the periodic lookups. A `FindPeers` of these tests that
//!   fails shows the log of the process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use data_encoding::{BASE64, HEXLOWER};
use ethswarm_proto::discv5 as pb;
use ipc::testkit::devnet::{devnet_genesis_state, write_network_file, KURTOSIS_CONFIG};
use pb::discovery_service_client::DiscoveryServiceClient;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};

const SECRET: [u8; 32] = [0x42; 32];
const WAIT: Duration = Duration::from_secs(60);
/// The line of the `[discv5]` table that most hosts add: a lookup every 200 ms.
const LOOKUPS: &str = "lookup_interval_ms = 200\n";

fn me() -> (u32, u32) {
    let c = ipc::uds::Ownership::current();
    (c.uid, c.gid)
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A child that is killed and reaped however the test ends; its stderr is read as it comes.
struct Owned {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    reader: std::thread::JoinHandle<()>,
}

impl Owned {
    fn spawn(mut command: Command) -> Self {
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
            child,
            stderr,
            reader,
        }
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    /// The exit code, once the child has exited and its stderr is read to its end.
    fn wait(&mut self) -> Option<i32> {
        let by = Instant::now() + WAIT;
        while Instant::now() < by {
            if let Some(status) = self.child.try_wait().unwrap() {
                while !self.reader.is_finished() {
                    assert!(Instant::now() < by, "stderr stays open:\n{}", self.log());
                    std::thread::sleep(Duration::from_millis(5));
                }
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the child did not exit in time:\n{}", self.log());
    }

    fn terminate(&self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn an_argument_is_a_usage_error() {
    let mut child = Owned::spawn({
        let mut c = Command::new(env!("CARGO_BIN_EXE_cl-discv5"));
        c.arg("--listen");
        c
    });
    assert_eq!(child.wait(), Some(64));
    assert!(child.log().contains("takes no argument"), "{}", child.log());
}

/// The files of one cl-discv5: its config, network, runtime root and credential.
struct Host {
    _dir: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    state: PathBuf,
    credentials: PathBuf,
    _sealed: Sealed,
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

impl Host {
    /// A host with [`LOOKUPS`].
    fn new() -> Self {
        Self::with_discv5(LOOKUPS)
    }

    /// A host with the lines `discv5` in the `[discv5]` table of its config, after the UDP
    /// address and the state directory.
    fn with_discv5(discv5: &str) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        let net = root.join("network");
        mkdir(&net, 0o755);
        write_network_file(net.join("config.yaml"), KURTOSIS_CONFIG);
        write_network_file(net.join("genesis.ssz"), devnet_genesis_state(64));
        mkdir(&root.join("run"), 0o755);
        mkdir(&root.join("state"), 0o700);
        let credentials = root.join("credentials");
        mkdir(&credentials, 0o700);
        let key = credentials.join(node_key::CREDENTIAL);
        std::fs::File::create(&key)
            .unwrap()
            .write_all(&SECRET)
            .unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let text = format!(
            "network_dir = \"{}\"\nmetrics_port = 9103\ndrain_timeout_ms = 5000\n\n\
             [socket]\nroot = \"{}\"\ngroup = {gid}\n\n[callers]\ncl-p2p = {uid}\n\n[methods]\n\
             \"/ethswarm.discv5.v1.DiscoveryService/WatchPeers\" = [\"cl-p2p\"]\n\
             \"/ethswarm.discv5.v1.DiscoveryService/GetLocalEnr\" = [\"cl-p2p\"]\n\
             \"/ethswarm.discv5.v1.DiscoveryService/FindPeers\" = [\"cl-p2p\"]\n\
             \"/ethswarm.discv5.v1.DiscoveryService/UpdateEnr\" = [\"cl-p2p\"]\n\n\
             [discv5]\nmode = \"local\"\nlisten_ip = \"127.0.0.1\"\nudp_port = {}\n\
             enr_ip = \"127.0.0.1\"\ntcp_port = 9000\nstate_dir = \"{}\"\n{discv5}",
            net.display(),
            root.join("run").display(),
            free_udp_port(),
            root.join("state").display()
        );
        let config = root.join("cl-discv5.toml");
        write_read_only(&config, &text);
        let sealed = Sealed::new(root);
        Self {
            socket: root.join("run/cl-discv5/cl-discv5.sock"),
            state: root.join("state"),
            config,
            credentials,
            _sealed: sealed,
            _dir: dir,
        }
    }

    fn start(&self) -> Owned {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cl-discv5-test"));
        command
            .env(cl_discv5::process::TEST_CONFIG_ENV, &self.config)
            .env(node_key::CREDENTIALS_DIRECTORY, &self.credentials);
        Owned::spawn(command)
    }
}

async fn connect(socket: &Path, child: &Owned) -> tonic::transport::Channel {
    let by = tokio::time::Instant::now() + WAIT;
    loop {
        if let Ok(channel) = ipc::uds::connect_path(socket, me().0).await {
            return channel;
        }
        assert!(
            tokio::time::Instant::now() < by,
            "never served:\n{}",
            child.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_service_serves_and_stops_cleanly_on_sigterm() {
    let host = Host::new();
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    let mut client = DiscoveryServiceClient::new(channel);
    let enr = client
        .get_local_enr(pb::GetLocalEnrRequest {})
        .await
        .unwrap()
        .into_inner()
        .enr
        .unwrap()
        .text;
    assert!(enr.starts_with("enr:"), "{enr}");
    let started: cl_discv5::enr::Enr = enr.parse().unwrap();
    // cl-p2p tells our attestation subnets and custody group count: the running record takes them
    // through the ACL.
    let attnets = 0b11u64 << 30;
    let request = pb::UpdateEnrRequest {
        attnets: attnets.to_le_bytes().to_vec(),
        cgc: 128,
        ..Default::default()
    };
    let updated = client.update_enr(request).await.unwrap().into_inner();
    let updated: cl_discv5::enr::Enr = updated.enr.unwrap().text.parse().unwrap();
    let read = cl_discv5::enr::EnrFields::read(&updated).unwrap();
    assert_eq!((read.attnets, read.cgc), (attnets, Some(128)));
    assert_eq!(updated.seq(), started.seq() + 1, "one change of both");
    // The config is from before `SetBannedNodes`: the service starts, and denies that method.
    let bans = client.set_banned_nodes(pb::SetBannedNodesRequest::default());
    let denied = bans.await.unwrap_err();
    assert_eq!(denied.code(), tonic::Code::PermissionDenied, "{denied:?}");
    let network = Arc::new(ipc::testkit::devnet::kurtosis_hello("test"));
    let link = ipc::Link::network(network, 1).unwrap();
    let mut found = client
        .find_peers(pb::FindPeersRequest {
            attnets: vec![0],
            target: 1,
            hello: Some(link.local()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let hello = tokio::time::timeout(WAIT, found.message()).await.unwrap();
    assert!(
        matches!(
            hello.unwrap().and_then(|f| f.frame),
            Some(pb::find_peers_response::Frame::Hello(_))
        ),
        "the hello"
    );
    let end = tokio::time::timeout(WAIT, found.message()).await.unwrap();
    assert!(end.unwrap().is_none(), "no peer to find");
    let mut stream = client
        .watch_peers(pb::WatchPeersRequest {
            hello: Some(link.local()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_some(), "the hello");
    child.terminate();
    // The open stream ends first, so it cannot hold the drain.
    assert_eq!(
        stream.message().await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(0), "{log}");
    assert!(
        std::fs::symlink_metadata(&host.socket).is_err(),
        "socket removed"
    );
    assert!(log.contains(r#""message":"discv5 started""#), "{log}");
    assert!(log.contains(&enr), "the record is logged:\n{log}");
    assert!(log.contains(r#""message":"stopped""#), "{log}");
    // The key never shows, in hex or base64.
    assert!(!log.contains(&HEXLOWER.encode(&SECRET)), "{log}");
    assert!(!log.contains(&BASE64.encode(&SECRET)), "{log}");
}

/// How often a start is tried again with a new UDP port, when another process took the port
/// between its choice and the start.
const PORT_TRIES: usize = 5;

/// The channel of `child` once it serves. `None` if the child ended because another process has
/// its UDP port: discv5 binds the port before the socket is served.
async fn served(socket: &Path, child: &mut Owned) -> Option<tonic::transport::Channel> {
    let by = tokio::time::Instant::now() + WAIT;
    loop {
        if let Ok(channel) = ipc::uds::connect_path(socket, me().0).await {
            return Some(channel);
        }
        if child.child.try_wait().unwrap().is_some() {
            let code = child.wait();
            let log = child.log();
            assert!(log.contains("AddrInUse"), "ended with {code:?}:\n{log}");
            return None;
        }
        let now = tokio::time::Instant::now();
        assert!(now < by, "never served:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A cl-discv5 that serves, and its host. The config of a host names a UDP port that was free
/// when the host was made. If another process has the port at the start, a new host is tried.
async fn started() -> (Host, Owned, tonic::transport::Channel) {
    started_with(LOOKUPS).await
}

/// [`started`] for a host with the lines `discv5` in its `[discv5]` table.
async fn started_with(discv5: &str) -> (Host, Owned, tonic::transport::Channel) {
    for _ in 0..PORT_TRIES {
        let host = Host::with_discv5(discv5);
        let mut child = host.start();
        if let Some(channel) = served(&host.socket, &mut child).await {
            return (host, child, channel);
        }
    }
    panic!("no free UDP port in {PORT_TRIES} starts");
}

/// The cl-discv5 of `host`, started again. The record keeps its UDP port, so the port stays the
/// one of the config: while another process has it, the start is tried again, until `by`.
async fn restarted(host: &Host, by: tokio::time::Instant) -> (Owned, tonic::transport::Channel) {
    loop {
        let mut child = host.start();
        if let Some(channel) = served(&host.socket, &mut child).await {
            return (child, channel);
        }
        let now = tokio::time::Instant::now();
        assert!(now < by, "the UDP port stays taken:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A started discv5 node on the fork of `service`, its events and its record text. Its UDP port
/// is one that the system chose. If another process has the port at the start, a new port is
/// tried.
async fn node_on_the_fork_of(
    service: &cl_discv5::enr::Enr,
) -> (
    cl_discv5::service::Discovery,
    cl_discv5::service::Events,
    String,
) {
    let fields = cl_discv5::enr::EnrFields::read(service).unwrap();
    let fork = p2p_wire::enr::ForkFields {
        eth2: fields.eth2,
        nfd: fields.nfd.unwrap(),
    };
    let key = cl_discv5::enr::CombinedKey::generate_secp256k1;
    node_with(&fork, key, 0).await
}

/// A started discv5 node on `fork` with the key that `key` gives and the attestation subnets
/// `attnets`, its events and its record text. Its UDP port is one that the system chose. If
/// another process has the port at the start, a new port is tried.
async fn node_with(
    fork: &p2p_wire::enr::ForkFields,
    key: impl Fn() -> cl_discv5::enr::CombinedKey,
    attnets: u64,
) -> (
    cl_discv5::service::Discovery,
    cl_discv5::service::Events,
    String,
) {
    use cl_discv5::enr::{build_local_enr, set_attnets, LocalAddr};
    use cl_discv5::service::{Discovery, DiscoveryConfig};
    use std::net::{IpAddr, Ipv4Addr};

    let loopback = Ipv4Addr::LOCALHOST;
    let mut config = DiscoveryConfig::new(IpAddr::V4(loopback), p2p_wire::ip::NetworkMode::Local);
    let mut refused = String::new();
    for _ in 0..PORT_TRIES {
        let key = key();
        config.udp_port = free_udp_port();
        let addr = LocalAddr {
            udp_port: config.udp_port,
            ..LocalAddr::new(loopback)
        };
        let mut enr = build_local_enr(&key, fork, 4, &addr).unwrap();
        set_attnets(&mut enr, &key, attnets).unwrap();
        let text = enr.to_base64();
        let mut discovery = Discovery::new(enr, key, &config).unwrap();
        match discovery.start().await {
            Ok(events) => return (discovery, events, text),
            Err(e) => refused = e.to_string(),
        }
        assert!(refused.contains("AddrInUse"), "{refused}");
    }
    panic!("no free UDP port in {PORT_TRIES} starts: {refused}");
}

/// A `WatchPeers` stream of the service behind `channel`, after its Hello. The Hello is the
/// first frame, and it comes before `by`.
async fn watch(
    channel: tonic::transport::Channel,
    by: tokio::time::Instant,
) -> tonic::Streaming<pb::WatchPeersResponse> {
    let network = Arc::new(ipc::testkit::devnet::kurtosis_hello("test"));
    let hello = Some(ipc::Link::network(network, 1).unwrap().local());
    let mut client = DiscoveryServiceClient::new(channel);
    let opened = client.watch_peers(pb::WatchPeersRequest { hello });
    let opened = tokio::time::timeout_at(by, opened).await;
    let mut stream = opened.expect("the stream in time").unwrap().into_inner();
    let first = tokio::time::timeout_at(by, stream.message()).await;
    let first = first.expect("the Hello in time").unwrap();
    let first = first.and_then(|response| response.frame);
    let hello = matches!(first, Some(pb::watch_peers_response::Frame::Hello(_)));
    assert!(hello, "the first frame is the Hello: {first:?}");
    stream
}

/// Whether `stream` gives the record `node` before `by`: a record of the routing table at the
/// open of the stream, or one that discv5 reports after it.
async fn gives(
    stream: &mut tonic::Streaming<pb::WatchPeersResponse>,
    node: &str,
    by: tokio::time::Instant,
) -> bool {
    while let Ok(Ok(Some(response))) = tokio::time::timeout_at(by, stream.message()).await {
        if let Some(pb::watch_peers_response::Frame::Body(body)) = response.frame {
            let record = body.candidate.and_then(|candidate| candidate.enr);
            if record.is_some_and(|enr| enr.text == node) {
                return true;
            }
        }
    }
    false
}

/// ARCH §10, warm restart: the discv5 routing table and the local record are kept across a
/// restart of the process.
///
/// `UpdateEnr` raises the `seq` of the record before the stop. A node finds the running
/// service, so the service has its record in the table. The node then stops for good, and the
/// service stops on SIGTERM. Nothing on the network names that node any more, so the new process
/// can have its record only from `table.enrs`. A record that the new process builds has `seq` 1
/// and the start value of the custody group count, so the record with the raised `seq` can come
/// only from `local.enr`.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_keeps_the_routing_table_and_the_record_of_the_state_directory() {
    use cl_discv5::enr::Enr;

    let (host, mut child, channel) = started().await;
    let mut client = DiscoveryServiceClient::new(channel.clone());
    let built = client.get_local_enr(pb::GetLocalEnrRequest {}).await;
    let built: Enr = built
        .unwrap()
        .into_inner()
        .enr
        .unwrap()
        .text
        .parse()
        .unwrap();
    let update = pb::UpdateEnrRequest {
        attnets: vec![0; 8],
        cgc: 2 * cl_discv5::process::START_CGC,
        ..Default::default()
    };
    let ours = client.update_enr(update).await.unwrap().into_inner();
    let ours = ours.enr.unwrap().text;
    let service: Enr = ours.parse().unwrap();
    assert!(service.seq() > built.seq(), "the update raises the seq");

    // The node asks the service until the service reports its record.
    let (discovery, events, node) = node_on_the_fork_of(&service).await;
    discovery.add_enr(service.clone()).unwrap();
    let by = tokio::time::Instant::now() + WAIT;
    let mut records = watch(channel, by).await;
    let asks = async {
        loop {
            let _ = discovery.find_peers(service.node_id(), 1).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let found = tokio::select! {
        found = gives(&mut records, &node, by) => found,
        () = asks => false,
    };
    assert!(found, "the service never had the node:\n{}", child.log());
    drop((records, events, discovery));
    child.terminate();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(0), "{log}");
    let saved = cl_discv5::persist::load_table(&host.state).unwrap();
    let saved: Vec<String> = saved.iter().map(Enr::to_base64).collect();
    assert!(saved.contains(&node), "the table file: {saved:?}");

    // The node is gone: only the state directory names it. The reads have a deadline of their
    // own: a start that waited for its UDP port takes none of their time.
    let (child, channel) = restarted(&host, tokio::time::Instant::now() + WAIT).await;
    let by = tokio::time::Instant::now() + WAIT;
    let mut records = watch(channel.clone(), by).await;
    let loaded = gives(&mut records, &node, by).await;
    assert!(loaded, "the table was not loaded:\n{}", child.log());
    let mut client = DiscoveryServiceClient::new(channel);
    let again = client.get_local_enr(pb::GetLocalEnrRequest {});
    let again = tokio::time::timeout_at(by, again).await;
    let again = again.unwrap_or_else(|_| panic!("no record in time:\n{}", child.log()));
    let again = again.unwrap().into_inner().enr.unwrap().text;
    assert_eq!(again, ours, "the record of before the stop, with its seq");
}

/// The key whose secret has `seed` in its last two bytes and zero in the others.
fn seeded_key(seed: u16) -> cl_discv5::enr::CombinedKey {
    let mut secret = [0u8; 32];
    secret[30..].copy_from_slice(&seed.to_be_bytes());
    cl_discv5::enr::CombinedKey::secp256k1_from_bytes(&mut secret).unwrap()
}

/// The log2 distance between two node IDs, 0 for the same ID.
fn log2_distance(a: &cl_discv5::enr::NodeId, b: &cl_discv5::enr::NodeId) -> u32 {
    let differ = std::iter::zip(a.raw(), b.raw()).map(|(a, b)| a ^ b);
    let same_bits: u32 = differ
        .scan(false, |ended, byte| {
            let bits = (!*ended).then(|| byte.leading_zeros());
            *ended |= byte != 0;
            bits
        })
        .sum();
    256 - same_bits
}

/// A cl-discv5 with one boot node in its config, and a peer that only that boot node knows.
struct NearTheBootNode {
    _host: Host,
    child: Owned,
    channel: tonic::transport::Channel,
    boot: cl_discv5::service::Discovery,
    /// The peer: on the fork of the service, on attestation subnet 0, at log2 distance 242
    /// from the boot node. The boot node does not have its record yet.
    near: cl_discv5::service::Discovery,
    near_text: String,
    _events: [cl_discv5::service::Events; 2],
}

/// Starts a boot node, a cl-discv5 with that boot node and the lines `discv5` in its config, and
/// the peer of [`NearTheBootNode`]. The keys of the two nodes are fixed for their distance: a
/// lookup asks the boot node for 242 only when its target is at 241, 242 or 243 from it, which is
/// one random target in about 9,000.
async fn near_the_boot_node(discv5: &str) -> NearTheBootNode {
    use cl_discv5::enr::Enr;

    // The boot node starts before the service, on the first Fulu epoch of the network. The
    // service takes a boot node of its config whatever the fork of its record.
    let network = ipc::testkit::devnet::kurtosis_hello("test");
    let fulu = network_config::ForkName::Fulu;
    let fulu = network.config().fork_schedule().fork_epoch(fulu);
    let root = network.genesis().genesis_validators_root;
    let fork = p2p_wire::enr::ForkFields::from_schedule(network.config(), &root, fulu.unwrap_or(0));
    let (boot, boot_events, boot_text) = node_with(&fork.unwrap(), || seeded_key(5), 0).await;
    let lines = format!("bootnodes = [\"{boot_text}\"]\n{discv5}");
    let (host, child, channel) = started_with(&lines).await;

    let mut client = DiscoveryServiceClient::new(channel.clone());
    let service = client.get_local_enr(pb::GetLocalEnrRequest {}).await;
    let service: Enr = (service.unwrap().into_inner().enr.unwrap().text)
        .parse()
        .unwrap();
    let fields = cl_discv5::enr::EnrFields::read(&service).unwrap();
    let fork = p2p_wire::enr::ForkFields {
        eth2: fields.eth2,
        nfd: fields.nfd.unwrap(),
    };
    let (near, near_events, near_text) = node_with(&fork, || seeded_key(209), 1).await;
    let (boot_id, near_id) = (boot.local_enr().node_id(), near.local_enr().node_id());
    assert_eq!(log2_distance(&boot_id, &near_id), 242, "the keys");
    NearTheBootNode {
        _host: host,
        child,
        channel,
        boot,
        near,
        near_text,
        _events: [boot_events, near_events],
    }
}

/// The records of the answer of `child` to a `FindPeers` for the attestation subnets `attnets`,
/// as text. A call that fails, or that has no answer at `by`, panics with the log of `child`.
async fn find_peers(
    channel: tonic::transport::Channel,
    child: &Owned,
    attnets: Vec<u32>,
    by: tokio::time::Instant,
) -> Vec<String> {
    let network = Arc::new(ipc::testkit::devnet::kurtosis_hello("test"));
    let request = pb::FindPeersRequest {
        attnets,
        target: 16,
        hello: Some(ipc::Link::network(network, 1).unwrap().local()),
        ..Default::default()
    };
    let mut client = DiscoveryServiceClient::new(channel);
    let answer = async {
        let mut stream = client.find_peers(request).await?.into_inner();
        let mut records = Vec::new();
        while let Some(response) = stream.message().await? {
            if let Some(pb::find_peers_response::Frame::Body(body)) = response.frame {
                records.extend(body.candidate.and_then(|c| c.enr).map(|enr| enr.text));
            }
        }
        Ok::<_, tonic::Status>(records)
    };
    match tokio::time::timeout_at(by, answer).await {
        Ok(Ok(records)) => records,
        Ok(Err(status)) => panic!("FindPeers failed: {status:?}\n{}", child.log()),
        Err(_) => panic!("no answer of FindPeers in time:\n{}", child.log()),
    }
}

/// A `FindPeers` that fails shows the log of the child: the service has stopped, so the call
/// has no server, and the panic of [`find_peers`] has the last line of the stopped process.
#[tokio::test(flavor = "multi_thread")]
#[should_panic(expected = r#""message":"stopped""#)]
async fn a_find_peers_that_fails_shows_the_log_of_the_child() {
    let (_host, mut child, channel) = started().await;
    child.terminate();
    let code = tokio::task::block_in_place(|| child.wait());
    // No log here: this panic must not look like the one of `find_peers`.
    assert_eq!(code, Some(0), "the service ends cleanly");
    let by = tokio::time::Instant::now() + WAIT;
    find_peers(channel, &child, vec![0], by).await;
}

/// #2135: `FindPeers` of the running process finds a peer that only the boot node of its config
/// knows, at log2 distance 242 from that boot node, within two rounds of 16 lookups.
///
/// This holds only with both calls of the process: the boot nodes of the config are the bases
/// of the near targets (`Discovery::add_boot_node`), and a lookup of `FindPeers` takes its
/// target from them (`Discovery::lookup_target`). With `add_enr` or a random target in their
/// place, a lookup finds the peer once in about 9,000.
///
/// The process runs one periodic lookup, at its start, and that one returns one peer. So the
/// lookups of `FindPeers` count alone, and no other lookup brings the peer to the routing table.
/// Each request wants another set of subnets, so that each is a new lookup: an answer is cached
/// for its slot.
#[tokio::test(flavor = "multi_thread")]
async fn find_peers_finds_a_peer_close_to_the_boot_node_of_the_config() {
    let lines = "lookup_interval_ms = 3600000\nlookup_peers = 1\n";
    let net = near_the_boot_node(lines).await;
    net.boot.add_enr(net.near.local_enr()).unwrap();
    let by = tokio::time::Instant::now() + 2 * WAIT;
    let mut found = None;
    for lookup in 1..=32 {
        let answer = find_peers(net.channel.clone(), &net.child, vec![0, lookup], by).await;
        if answer.contains(&net.near_text) {
            found = Some(lookup);
            break;
        }
    }
    let log = net.child.log();
    assert!(found.is_some(), "not found in 32 lookups:\n{log}");
}

/// #2135: the periodic lookups of the running process have near targets too, with a count of
/// their own. A watcher of the peers gets the peer of [`NearTheBootNode`] with no `FindPeers`
/// call at all: the boot node names it to a periodic lookup once in 16.
#[tokio::test(flavor = "multi_thread")]
async fn the_periodic_lookups_report_a_peer_close_to_the_boot_node_of_the_config() {
    let net = near_the_boot_node(&format!("{LOOKUPS}lookup_peers = 1\n")).await;
    let by = tokio::time::Instant::now() + WAIT;
    let mut records = watch(net.channel.clone(), by).await;
    net.boot.add_enr(net.near.local_enr()).unwrap();
    let found = gives(&mut records, &net.near_text, by).await;
    assert!(found, "no watcher got the peer:\n{}", net.child.log());
}

//! What the owner keeps of its peers, writes to the peer DB and dials after a restart.

use super::*;
use crate::peers::bans::{Bans, BAN_DURATION};
use crate::persist::{PeerDb, PeerRecord, PeerSnapshot, MAX_PEERS};
use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint};
use libp2p::swarm::ConnectionId;

const PUBLIC: &str = "/ip4/8.8.8.8/tcp/9000";

fn owner() -> Owner<Mainnet> {
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
    sepolia_owner(status, U256::ZERO, &mut Registry::default()).0
}

fn addr(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

fn texts(addrs: &[Multiaddr]) -> Vec<String> {
    addrs.iter().map(ToString::to_string).collect()
}

fn record(peer: PeerId, addrs: &[&str], score: f64, seen: u64) -> PeerRecord {
    PeerRecord {
        peer,
        addrs: addrs.iter().map(|a| addr(a)).collect(),
        last_seen_unix_ms: seen,
        score,
    }
}

/// The swarm says that `peer` connected: our dial of `at`, or an inbound connection from it.
fn opened(owner: &mut Owner<Mainnet>, peer: PeerId, at: &str, dialled: bool) {
    let endpoint = if dialled {
        ConnectedPoint::Dialer {
            // As the swarm reports the address of a dial to a known peer.
            address: addr(at).with_p2p(peer).unwrap(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        }
    } else {
        ConnectedPoint::Listener {
            local_addr: addr("/ip4/192.0.2.1/tcp/9000"),
            send_back_addr: addr(at),
        }
    };
    owner.on_event(SwarmEvent::ConnectionEstablished {
        peer_id: peer,
        connection_id: ConnectionId::new_unchecked(1),
        endpoint,
        num_established: std::num::NonZeroU32::MIN,
        concurrent_dial_errors: None,
        established_in: Duration::ZERO,
    });
}

fn closed(owner: &mut Owner<Mainnet>, peer: PeerId) {
    owner.on_event(SwarmEvent::ConnectionClosed {
        peer_id: peer,
        connection_id: ConnectionId::new_unchecked(1),
        endpoint: ConnectedPoint::Listener {
            local_addr: addr("/ip4/192.0.2.1/tcp/9000"),
            send_back_addr: addr(PUBLIC),
        },
        num_established: 0,
        cause: None,
    });
}

/// identify of `key`'s peer with the addresses that it says it listens on.
fn identified(owner: &mut Owner<Mainnet>, key: &Keypair, listen: &[&str]) {
    let event = identify::Event::Received {
        connection_id: ConnectionId::new_unchecked(1),
        peer_id: key.public().to_peer_id(),
        info: identify::Info {
            public_key: key.public(),
            protocol_version: "eth2/1.0.0".into(),
            agent_version: "test".into(),
            listen_addrs: listen.iter().map(|a| addr(a)).collect(),
            protocols: Vec::new(),
            observed_addr: addr(PUBLIC),
            signed_peer_record: None,
        },
    };
    owner.on_event(SwarmEvent::Behaviour(SpecBehaviourEvent::Identify(event)));
}

/// What `owner` dials after a restart on a peer DB with `peers`, with room for `target` dials.
fn restored(
    owner: &mut Owner<Mainnet>,
    peers: Vec<PeerRecord>,
    target: usize,
) -> Vec<(PeerId, Vec<Multiaddr>)> {
    let dir = tempfile::tempdir().unwrap();
    let db = PeerDb::new(dir.path());
    let bans = Vec::new();
    db.save(&PeerSnapshot { peers, bans }).unwrap();
    owner.peer_db = Some(db);
    owner.target_peers = target;
    owner.dialer = peers::Dialer::new(target, Vec::new(), NetworkMode::Public);
    owner.restore_peers();
    owner.dialer.due(tokio::time::Instant::now())
}

/// The addresses that a peer advertises in identify are neither kept, written nor dialled. The
/// address of our dial stays, without the peer ID that the swarm adds to it.
#[tokio::test]
async fn identify_listen_addrs_are_never_persisted_or_dialled() {
    let mut owner = owner();
    let dir = tempfile::tempdir().unwrap();
    owner.peer_db = Some(PeerDb::new(dir.path()));
    let key = Keypair::generate_secp256k1();
    let peer = key.public().to_peer_id();
    opened(&mut owner, peer, PUBLIC, true);
    let advertised = [
        "/ip4/169.254.169.254/tcp/80",
        "/ip4/10.0.0.1/tcp/22",
        "/ip4/1.1.1.1/tcp/9000",
    ];
    identified(&mut owner, &key, &advertised);
    assert_eq!(texts(&owner.known[&peer].addrs), [PUBLIC]);
    owner.save_peers();

    let saved = owner.peer_db.as_ref().unwrap().load().unwrap().peers;
    assert_eq!(saved.len(), 1);
    assert_eq!(texts(&saved[0].addrs), [PUBLIC]);
    let due = restored(&mut self::owner(), saved, 4);
    assert_eq!(due, [(peer, vec![addr(PUBLIC)])]);
}

/// A peer keeps the addresses that it was connected at and that the network mode allows, the last
/// dial first, four at most. An inbound address does not take the place of a dialled one.
#[tokio::test]
async fn a_peer_keeps_the_validated_addresses_of_its_connections() {
    let mut owner = owner();
    let private = PeerId::random();
    opened(&mut owner, private, "/ip4/10.0.0.1/tcp/9000", false);
    assert_eq!(owner.known[&private].addrs, []);

    let peer = PeerId::random();
    opened(&mut owner, peer, "/ip4/8.8.8.8/tcp/50000", false);
    let kept = |owner: &Owner<Mainnet>| texts(&owner.known[&peer].addrs);
    assert_eq!(kept(&owner), ["/ip4/8.8.8.8/tcp/50000"]);
    let port = |n| format!("/ip4/8.8.8.8/tcp/{n}");
    for n in [9001, 9002, 9003, 9004, 9005, 9004] {
        opened(&mut owner, peer, &port(n), true);
    }
    let dialled = [port(9004), port(9005), port(9003), port(9002)];
    assert_eq!(kept(&owner), dialled);
    opened(&mut owner, peer, "/ip4/8.8.8.8/tcp/50001", false);
    assert_eq!(kept(&owner), dialled);
}

/// A ban of `bans.json` holds for a peer of the peer DB, also when `peers.json` does not have the
/// ban. A banned peer takes no place of a peer that can be dialled.
#[tokio::test]
async fn restore_skips_the_banned_peers() {
    let mut owner = owner();
    let (banned, good) = (PeerId::random(), PeerId::random());
    let ban = Ban {
        peer: banned,
        ip: None,
        until: tokio::time::Instant::now() + BAN_DURATION,
        reason: GRAYLISTED.into(),
    };
    owner.swarm.behaviour_mut().bans = Bans::new(vec![ban], Default::default());
    let peers = vec![
        record(banned, &["/ip4/1.1.1.1/tcp/9000"], 9.0, 20),
        record(good, &[PUBLIC], 1.0, 10),
    ];
    assert_eq!(
        restored(&mut owner, peers, 1),
        [(good, vec![addr(PUBLIC)])],
        "the banned peer is the best one of the DB, and there is one place"
    );
}

/// A peer DB can hold any address. On a public network the start dials no private address and no
/// cloud metadata service, and four addresses of a peer at most.
#[tokio::test]
async fn restore_filters_and_caps_the_addresses() {
    let (bad, mixed) = (PeerId::random(), PeerId::random());
    let forbidden = [
        "/ip4/169.254.169.254/tcp/80",
        "/ip6/fd00:ec2::254/tcp/80",
        "/ip4/10.0.0.1/tcp/9000",
        "/ip4/127.0.0.1/tcp/9000",
        "/ip6/::ffff:169.254.169.254/tcp/80",
        "/dns4/metadata.example/tcp/80",
    ];
    // An older version wrote the addresses with the peer ID.
    let named = format!("/ip4/8.8.8.1/tcp/9000/p2p/{mixed}");
    let mut addrs = forbidden.to_vec();
    addrs.push(&named);
    let more: Vec<String> = (2..9).map(|n| format!("/ip4/8.8.8.{n}/tcp/9000")).collect();
    addrs.extend(more.iter().map(String::as_str));
    let peers = vec![
        record(bad, &forbidden, 9.0, 20),
        record(mixed, &addrs, 1.0, 10),
    ];
    let due = restored(&mut owner(), peers, 4);
    let dialled: Vec<_> = due.iter().map(|(peer, _)| *peer).collect();
    assert_eq!(dialled, [mixed], "{due:?}");
    let expected: Vec<String> = (1..=peers::MAX_ADDRS)
        .map(|n| format!("/ip4/8.8.8.{n}/tcp/9000"))
        .collect();
    assert_eq!(texts(&due[0].1), expected);
}

/// The peers of one AS hold their share of the dialer's places after a restart too.
#[tokio::test]
async fn restore_counts_the_peers_of_an_as() {
    let mut owner = owner();
    let limits = AsnLimits::share_of(160, 4);
    let table = asn_table("8.0.0.0 15 64500\n");
    owner.swarm.behaviour_mut().asn = AsnCaps::new(table, limits, Default::default());
    let most = peers::MAX_CANDIDATES_PER_ASN;
    let peers = (0..most + 40)
        .map(|n| {
            let at = format!("/ip4/8.{}.{}.1/tcp/9000", n / 256, n % 256);
            record(PeerId::random(), &[&at], 1.0, 10)
        })
        .collect();
    let due = restored(&mut owner, peers, most + 40);
    assert_eq!(due.len(), most);
}

/// The known peers stay within the bound while peers come and go. The peer that leaves has the
/// lowest score, then the oldest last-seen time, and is never a connected one.
#[tokio::test]
async fn the_known_peers_are_bounded() {
    let mut owner = owner();
    let connected = PeerId::random();
    opened(&mut owner, connected, PUBLIC, false);
    owner.known.get_mut(&connected).unwrap().score = -100.0;
    owner.known.get_mut(&connected).unwrap().last_seen_unix_ms = 0;
    let (lowest, oldest) = (PeerId::random(), PeerId::random());
    owner.known.insert(lowest, record(lowest, &[], -1.0, 99));
    owner.known.insert(oldest, record(oldest, &[], 1.0, 1));
    let good: Vec<PeerId> = (3..MAX_PEERS).map(|_| PeerId::random()).collect();
    for peer in &good {
        owner.known.insert(*peer, record(*peer, &[], 1.0, 2));
    }
    assert_eq!(owner.known.len(), MAX_PEERS);

    for gone in [lowest, oldest] {
        assert!(owner.known.contains_key(&gone));
        opened(&mut owner, PeerId::random(), PUBLIC, false);
        assert!(!owner.known.contains_key(&gone));
        assert_eq!(owner.known.len(), MAX_PEERS);
    }
    for _ in 0..200 {
        let peer = PeerId::random();
        opened(&mut owner, peer, PUBLIC, false);
        assert!(owner.known.contains_key(&peer), "the new peer is kept");
        assert!(owner.known.len() <= MAX_PEERS, "{}", owner.known.len());
        closed(&mut owner, peer);
    }
    assert!(owner.known.contains_key(&connected), "a connected peer");
    // One peer with no score at a time leaves: the peers with a good score stay, but for the one
    // that the first of them and the two above pushed out.
    let left = good.iter().filter(|p| owner.known.contains_key(p)).count();
    assert!(left + 3 >= good.len(), "{left} of {}", good.len());
}

/// A save writes the score that gossipsub has now, not the one at the connection, with the
/// connected peers first, then the higher score, then the later last-seen time. The score of a
/// peer that gossipsub forgot stays.
#[tokio::test]
async fn a_save_writes_the_live_scores_in_order() {
    use crate::behaviour::GossipsubSlot;
    use crate::gossip::IgnoreAll;
    use crate::peers::scoring::{tests as scored, ScoreThresholds};
    let mut owner = owner();
    let dir = tempfile::tempdir().unwrap();
    owner.peer_db = Some(PeerDb::new(dir.path()));
    let cfg = scored::fast_config(32, &ScoreThresholds::default());
    let gossip = IgnoreAll::new(&cfg, &mut Registry::default()).unwrap();
    owner.swarm.behaviour_mut().gossipsub = GossipsubSlot::from(Some(gossip));
    let (low, high) = (PeerId::random(), PeerId::random());
    for (n, peer) in [(1, low), (2, high)] {
        let gossip = owner.swarm.behaviour_mut().gossipsub.as_mut().unwrap();
        scored::connect(gossip, peer, n, &format!("/ip4/8.8.{n}.8/tcp/9000"), true);
        opened(&mut owner, peer, PUBLIC, false);
    }
    let gossip = owner.swarm.behaviour_mut().gossipsub.as_mut().unwrap();
    assert!(gossip.set_application_score(&low, -7.0));
    assert!(gossip.set_application_score(&high, 5.0));
    let live = |peer| gossip.gossipsub().peer_score(peer).unwrap();
    let (low_score, high_score) = (live(&low), live(&high));
    assert!(low_score < 0.0 && high_score > 0.0);

    let (best, newer, older) = (PeerId::random(), PeerId::random(), PeerId::random());
    for (peer, score, seen) in [(older, 1.0, 1), (best, 50.0, 1), (newer, 1.0, 2)] {
        owner.known.insert(peer, record(peer, &[], score, seen));
    }
    owner.save_peers();
    let saved = owner.peer_db.as_ref().unwrap().load().unwrap().peers;
    let saved: Vec<_> = saved.iter().map(|p| (p.peer, p.score)).collect();
    assert_eq!(
        saved,
        [
            (high, high_score),
            (low, low_score),
            (best, 50.0),
            (newer, 1.0),
            (older, 1.0),
        ]
    );
}

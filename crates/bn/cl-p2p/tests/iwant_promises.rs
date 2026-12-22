//! Live IWANT promises of a full swarm, measured with a counting allocator.
//!
//! gossipsub stores promises as `HashMap<MessageId, HashMap<PeerId, Instant>>`.
//! Each peer can add [`MAX_IHAVE_IDS`] new ids in one heartbeat. A promise lasts
//! [`IWANT_FOLLOWUP`], and gossipsub drops it at the next heartbeat, so the ids of
//! several heartbeats stay live together.
//!
//! The first test fills a copy of that map with the longest ids that the node requests
//! ([`MESSAGE_ID_LEN`]). The second sends the longest ids that one RPC can carry to a real node.

#![allow(unsafe_code)]

use cl_p2p::behaviour::{BehaviourEvent, ConnectionCaps};
use cl_p2p::gossip::config::{
    HEARTBEAT_INTERVAL, IWANT_FOLLOWUP, IWANT_PROMISE_BYTES, MAX_CONTROL_MESSAGE_SIZE,
    MAX_IHAVE_IDS, MAX_IHAVE_MESSAGES_HEARTBEAT,
};
use cl_p2p::gossip::{GossipConfig, IgnoreAll, IgnoreAllEvent};
use cl_p2p::transport::{build_swarm_with_gossip, MuxerBudget, SwarmConfig, TransportMetrics};
use consensus_types::caps::NetworkCaps;
use consensus_types::Mainnet;
use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _};
use libp2p::gossipsub::MessageId;
use libp2p::identity::Keypair;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder};
use p2p_wire::gossip::message_id::MESSAGE_ID_LEN;
use p2p_wire::gossip::{GossipKind, GossipTopic, SnappyTransform, TopicCaps};
use p2p_wire::rpc::codec::encode_varint;
use prometheus_client::registry::Registry;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};

struct Counting;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn record_alloc(size: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            LIVE.with(|live| {
                let now = live.get() + size;
                live.set(now);
                PEAK.with(|peak| peak.set(peak.get().max(now)));
            });
        }
    });
}

fn record_free(size: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            LIVE.with(|live| live.set(live.get().saturating_sub(size)));
        }
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_free(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_free(layout.size());
        record_alloc(new_size);
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Heartbeats whose promises can be live together: the follow-up, plus one heartbeat
/// because gossipsub drops an expired promise at the next heartbeat.
fn live_heartbeats() -> usize {
    let span = IWANT_FOLLOWUP + HEARTBEAT_INTERVAL;
    usize::try_from(span.as_millis().div_ceil(HEARTBEAT_INTERVAL.as_millis()))
        .expect("the live window fits in usize")
}

fn start_counting() {
    LIVE.with(|live| live.set(0));
    PEAK.with(|peak| peak.set(0));
    ON.with(|on| on.set(true));
}

/// The promise map of the pinned gossipsub over many heartbeats: each drops the promises of the
/// oldest one and adds new ids of every peer. The holes that the drops leave make the table of the
/// map grow once more than a first fill does.
#[test]
fn live_iwant_promises_of_a_full_swarm_fit_the_memory_budget() {
    let peers = ConnectionCaps::default().max_established as usize;
    let live = live_heartbeats();
    let peer_ids: Vec<PeerId> = (0..peers)
        .map(|_| PeerId::from(Keypair::generate_ed25519().public()))
        .collect();
    let epoch = Instant::now();

    start_counting();
    let mut promises: HashMap<MessageId, HashMap<PeerId, Instant>> = HashMap::new();
    let mut next = 0u64;
    let mut most = 0;
    for heartbeat in 0..10 * live {
        let now = epoch + HEARTBEAT_INTERVAL * u32::try_from(heartbeat).unwrap();
        promises.retain(|_, peers| {
            peers.retain(|_, expires| *expires > now);
            !peers.is_empty()
        });
        let expires = now + HEARTBEAT_INTERVAL * u32::try_from(live).unwrap();
        for peer in &peer_ids {
            for _ in 0..MAX_IHAVE_IDS {
                let mut id = [0u8; MESSAGE_ID_LEN];
                id[..8].copy_from_slice(&next.to_le_bytes());
                next += 1;
                let id = MessageId::new(&id);
                promises.entry(id).or_default().insert(*peer, expires);
            }
        }
        most = most.max(promises.len());
    }
    ON.with(|on| on.set(false));
    let peak = PEAK.with(Cell::get);
    drop(promises);

    assert_eq!(peers, 160);
    assert_eq!(live, 6);
    assert_eq!(most, peers * MAX_IHAVE_IDS * live);
    println!("peak {peak} bytes for {most} ids");
    assert!(
        peak <= IWANT_PROMISE_BYTES,
        "Live IWANT promises of a full swarm must stay within {IWANT_PROMISE_BYTES} bytes: {peak} bytes for {most} ids."
    );
}

const WAIT: Duration = Duration::from_secs(30);
/// As many as one IP may have.
const OFFERING_PEERS: usize = 8;

fn topic() -> GossipTopic {
    GossipTopic::new([0xab, 0xcd, 0x00, 0x12], GossipKind::BeaconBlock)
}

fn caps() -> TopicCaps {
    TopicCaps::gloas::<Mainnet>(&NetworkCaps::from_blob_schedule(21, &[]))
}

fn field(number: u64, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(number << 3 | 2, &mut out);
    encode_varint(value.len() as u64, &mut out);
    out.extend_from_slice(value);
    out
}

fn frame(rpc: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint(rpc.len() as u64, &mut out);
    out.extend_from_slice(rpc);
    out
}

/// An IHAVE of one id, the longest that [`MAX_CONTROL_MESSAGE_SIZE`] permits.
fn longest_ihave(seed: u64) -> Vec<u8> {
    let topic = field(1, topic().to_string().as_bytes());
    // A tag and a length of three bytes for `control`, `ihave` and the id.
    let mut id = vec![0u8; MAX_CONTROL_MESSAGE_SIZE - topic.len() - 3 * 4];
    id[..8].copy_from_slice(&seed.to_le_bytes());
    let rpc = field(3, &field(1, &[topic, field(2, &id)].concat()));
    assert_eq!(rpc.len(), MAX_CONTROL_MESSAGE_SIZE);
    frame(&rpc)
}

/// A message that the node counts once it has handled everything that the peer sent before it.
fn marker(tag: String) -> Vec<u8> {
    let topic = topic().to_string();
    let data = SnappyTransform::new(caps())
        .outbound(&topic, &tag.into_bytes().repeat(20))
        .unwrap();
    let message = [field(2, &data), field(4, topic.as_bytes())].concat();
    frame(&field(2, &message))
}

/// Speaks meshsub by hand: the one request is all that the peer sends, and it reads and drops what
/// the node sends.
#[derive(Clone)]
struct Offers {
    peer: usize,
    start: watch::Receiver<bool>,
}

impl request_response::Codec for Offers {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut chunk = vec![0u8; 64 * 1024];
        while io.read(&mut chunk).await? > 0 {}
        Ok(())
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, _: &mut T) -> io::Result<()>
    where
        T: AsyncRead + Unpin + Send,
    {
        Ok(())
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, (): ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&marker(format!("ready-{}", self.peer)))
            .await?;
        io.flush().await?;
        let _ = self.start.wait_for(|start| *start).await;
        let mut beat = tokio::time::interval(HEARTBEAT_INTERVAL);
        for heartbeat in 0..live_heartbeats() {
            beat.tick().await;
            for i in 0..MAX_IHAVE_MESSAGES_HEARTBEAT {
                let seed = ((self.peer * 100 + heartbeat) * 100 + i) as u64;
                io.write_all(&longest_ihave(seed)).await?;
                io.flush().await?;
            }
        }
        io.write_all(&marker(format!("done-{}", self.peer))).await?;
        io.flush().await?;
        std::future::pending().await
    }

    async fn write_response<T>(&mut self, _: &StreamProtocol, _: &mut T, (): ()) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        Ok(())
    }
}

async fn offer(node: Multiaddr, codec: Offers) {
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| {
            request_response::Behaviour::with_codec(
                codec,
                [(StreamProtocol::new("/meshsub/1.1.0"), ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(2 * WAIT),
            )
        })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(2 * WAIT))
        .build();
    swarm.dial(node).unwrap();
    loop {
        if let SwarmEvent::ConnectionEstablished { peer_id, .. } = swarm.select_next_some().await {
            swarm.behaviour_mut().send_request(&peer_id, ());
        }
    }
}

/// The service's gossipsub on the thread of the caller. Returns the bytes that the thread holds
/// more after the offers of every peer than before the first.
async fn node(addr: oneshot::Sender<Multiaddr>, start: watch::Sender<bool>) -> usize {
    let mut registry = Registry::default();
    let transport = TransportMetrics::register(&mut registry);
    let mut cfg = SwarmConfig::new(MuxerBudget::with_defaults(&transport));
    cfg.listen_addrs = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    cfg.idle_connection_timeout = 2 * WAIT;
    let mut gossip_cfg = GossipConfig::new(vec![topic()], caps(), Duration::from_secs(60));
    // Each heartbeat gives a peer its 10 IHAVE messages again, so the first must not wait for 5 s.
    gossip_cfg.heartbeat_initial_delay = HEARTBEAT_INTERVAL;
    let gossip = IgnoreAll::new(&gossip_cfg, &mut registry).unwrap();
    let (req_resp, _) = cl_p2p::testkit::control(
        &mut registry,
        cl_p2p::testkit::control_config(Some(p2p_wire::testkit::status())),
    );
    let mut swarm =
        build_swarm_with_gossip::<Mainnet>(Keypair::generate_secp256k1(), &cfg, req_resp, gossip)
            .unwrap();
    let mut addr = Some(addr);
    let mut markers = 0;
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                if let Some(addr) = addr.take() {
                    addr.send(address).unwrap();
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(IgnoreAllEvent::Ignored {
                ..
            })) => {
                markers += 1;
                if markers == OFFERING_PEERS {
                    start_counting();
                    start.send(true).unwrap();
                }
                if markers == 2 * OFFERING_PEERS {
                    ON.with(|on| on.set(false));
                    return LIVE.with(Cell::get);
                }
            }
            _ => {}
        }
    }
}

/// Eight peers offer the longest ids that one RPC can carry, in as many IHAVE messages as the node
/// accepts, for as long as a promise lives. They must not take the budget of the 160 peers of a
/// full swarm. A node that keeps such ids holds about 15 MB of them here.
#[tokio::test]
async fn the_longest_ids_of_an_ihave_do_not_enter_the_promises() {
    let (addr_tx, addr) = oneshot::channel();
    let (start_tx, start) = watch::channel(false);
    let (held_tx, held) = oneshot::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = held_tx.send(runtime.block_on(node(addr_tx, start_tx)));
    });
    let addr = addr.await.unwrap();
    for peer in 0..OFFERING_PEERS {
        let start = start.clone();
        tokio::spawn(offer(addr.clone(), Offers { peer, start }));
    }
    let held = tokio::time::timeout(WAIT, held)
        .await
        .expect("the node handled every offer")
        .unwrap();
    println!("held {held} bytes");
    assert!(
        held <= IWANT_PROMISE_BYTES,
        "The long ids of {OFFERING_PEERS} peers must stay within {IWANT_PROMISE_BYTES} bytes: {held} bytes."
    );
}

//! Our range requests against a scripted peer over the in-memory transport, on a paused clock.

use super::*;
use crate::rpc::ask_budget::{ASK_WINDOW, BACKGROUND_LAG, HEAD_RESERVE, MAX_ASKED, MAX_ASK_WAIT};
use crate::rpc::inbound::Control;
use crate::rpc::metrics::RpcMetrics;
use crate::testkit;
use consensus_types::Minimal;
use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _};
use libp2p::identity::Keypair;
use libp2p::request_response::{self, Event, Message, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, Swarm, SwarmBuilder};
use p2p_wire::rpc::codec::{
    decode_request, encode_error_chunk, encode_success_chunk, ContextTable,
};
use p2p_wire::rpc::protocols::{Protocol, Request, ResultCode};
use p2p_wire::testkit::{self as wire, FULU_DIGEST, GLOAS_DIGEST};
use ssz::Encode as _;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

type E = Minimal;
type Calls = mpsc::Sender<OutboundCall<E>>;
type Answered = (Vec<pb::ResponseChunk>, Duration);

const SECOND: Duration = Duration::from_secs(1);
/// The peers have Gloas from this slot on.
const GLOAS_SLOT: u64 = 800;
/// A chunk of Lighthouse while it paces 128 blocks over 10 s.
const PACE: Duration = Duration::from_millis(76);
/// What the clock may be late: the swarms run between two timers.
const SLACK: Duration = Duration::from_millis(100);

/// The bytes of an answer, each part after its delay. Then the stream ends, or it stays open.
#[derive(Debug)]
struct Steps {
    parts: Vec<(Duration, Vec<u8>)>,
    stays: bool,
}

/// `count` chunks from `start` on, one each `pace`.
fn paced(protocol: Protocol, start: u64, count: u64, pace: Duration) -> Steps {
    let chunk = |slot| {
        let chunk = match protocol {
            Protocol::EnvelopesByRangeV1 => {
                let envelope = wire::gloas_envelope::<E>(slot, vec![]);
                encode_success_chunk(Some(GLOAS_DIGEST), &envelope.as_ssz_bytes())
            }
            _ => encode_success_chunk(
                Some(FULU_DIGEST),
                &wire::fulu_block::<E>(slot).as_ssz_bytes(),
            ),
        };
        (pace, chunk.unwrap())
    };
    Steps {
        parts: (start..start + count).map(chunk).collect(),
        stays: false,
    }
}

#[derive(Clone)]
struct ScriptCodec;

impl request_response::Codec for ScriptCodec {
    type Protocol = &'static str;
    type Request = Vec<u8>;
    type Response = Steps;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        io.read_to_end(&mut bytes).await?;
        Ok(bytes)
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
    ) -> io::Result<Steps> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
        _: Vec<u8>,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        steps: Steps,
    ) -> io::Result<()> {
        for (delay, bytes) in steps.parts {
            tokio::time::sleep(delay).await;
            io.write_all(&bytes).await?;
            io.flush().await?;
        }
        if steps.stays {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
}

/// One behaviour for each protocol, so a request says which one it is of.
#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct Scripted {
    status: request_response::Behaviour<ScriptCodec>,
    blocks: request_response::Behaviour<ScriptCodec>,
    envelopes: request_response::Behaviour<ScriptCodec>,
}

impl Scripted {
    fn new() -> Self {
        let serve = |protocol: Protocol| {
            let config = request_response::Config::default().with_request_timeout(60 * SECOND);
            let protocols = [(protocol.id(), ProtocolSupport::Inbound)];
            request_response::Behaviour::with_codec(ScriptCodec, protocols, config)
        };
        Self {
            status: serve(Protocol::StatusV2),
            blocks: serve(Protocol::BlocksByRangeV2),
            envelopes: serve(Protocol::EnvelopesByRangeV1),
        }
    }
}

/// A range request that came: when, its first slot and its count.
type Came = (Instant, u64, u64);

/// A peer, and what it was asked for.
struct Peer {
    id: PeerId,
    addr: Multiaddr,
    came: Arc<Mutex<Vec<Came>>>,
}

fn swarm<B: NetworkBehaviour>(behaviour: B) -> Swarm<B> {
    SwarmBuilder::with_existing_identity(Keypair::generate_secp256k1())
        .with_tokio()
        .with_other_transport(crate::m2a_session::memory_transport)
        .expect("memory")
        .with_behaviour(|_| behaviour)
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(3600)))
        .build()
}

impl Peer {
    /// A peer that answers each range request with `script`, after it has noted it.
    async fn new(script: impl Fn(Protocol, u64, u64) -> Steps + Send + 'static) -> Self {
        let mut swarm = swarm(Scripted::new());
        swarm.listen_on("/memory/0".parse().unwrap()).unwrap();
        let addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address;
            }
        };
        let id = *swarm.local_peer_id();
        let came = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&came);
        tokio::spawn(async move {
            loop {
                let SwarmEvent::Behaviour(event) = swarm.select_next_some().await else {
                    continue;
                };
                let (protocol, event) = match event {
                    ScriptedEvent::Status(e) => (Protocol::StatusV2, e),
                    ScriptedEvent::Blocks(e) => (Protocol::BlocksByRangeV2, e),
                    ScriptedEvent::Envelopes(e) => (Protocol::EnvelopesByRangeV1, e),
                };
                let Event::Message {
                    message:
                        Message::Request {
                            request, channel, ..
                        },
                    ..
                } = event
                else {
                    continue;
                };
                let (start, count) = match decode_request(protocol, &request).unwrap() {
                    Request::BlocksByRange(r) => (r.start_slot, r.count),
                    Request::EnvelopesByRange(r) => (r.start_slot, r.count),
                    status => {
                        let ssz = status.ssz_body().unwrap();
                        let bytes = encode_success_chunk(None, &ssz).unwrap();
                        let steps = Steps {
                            parts: vec![(Duration::ZERO, bytes)],
                            stays: false,
                        };
                        let _ = swarm.behaviour_mut().status.send_response(channel, steps);
                        continue;
                    }
                };
                seen.lock().unwrap().push((Instant::now(), start, count));
                let steps = script(protocol, start, count);
                let scripted = swarm.behaviour_mut();
                let of = match protocol {
                    Protocol::BlocksByRangeV2 => &mut scripted.blocks,
                    _ => &mut scripted.envelopes,
                };
                let _ = of.send_response(channel, steps);
            }
        });
        Self { id, addr, came }
    }

    /// The rule of Lodestar: a request that brings the slots of the last 10 s of one protocol over
    /// 128 is refused. The other answers have a chunk in each slot that is `full`.
    async fn strict(full: bool) -> Self {
        let served = Mutex::new(Vec::<(Protocol, Instant, u64)>::new());
        Self::new(move |protocol, start, count| {
            let mut served = served.lock().unwrap();
            served.push((protocol, Instant::now(), count));
            let recent = |at: &Instant| at.elapsed() < 10 * SECOND;
            let ours = served
                .iter()
                .filter(|(p, at, _)| *p == protocol && recent(at));
            if ours.map(|(.., count)| count).sum::<u64>() > 128 {
                let refusal = encode_error_chunk(ResultCode::ResourceUnavailable, b"rate limit");
                return Steps {
                    parts: vec![(Duration::ZERO, refusal.unwrap())],
                    stays: false,
                };
            }
            paced(
                protocol,
                start,
                if full { count } else { 0 },
                Duration::ZERO,
            )
        })
        .await
    }

    /// The counts of the requests that came.
    fn asked(&self) -> Vec<u64> {
        let came = self.came.lock().unwrap();
        came.iter().map(|(.., count)| *count).collect()
    }
}

/// Our swarm, connected to `peers`, with the calls of the service.
async fn node(peers: &[&Peer]) -> Calls {
    let mut config = testkit::control_config(Some(wire::status()));
    let mut contexts = ContextTable::new();
    contexts.insert_from(0, FULU_DIGEST, network_config::ForkName::Fulu);
    let gloas = GLOAS_SLOT / E::slots_per_epoch();
    contexts.insert_from(gloas, GLOAS_DIGEST, network_config::ForkName::Gloas);
    config.contexts = Arc::new(contexts);
    config.ping_interval = Duration::from_secs(3600);
    let metrics = RpcMetrics::register(&mut prometheus_client::registry::Registry::default());
    let mut swarm = swarm(Control::<E>::new(config, metrics));
    for peer in peers {
        swarm.dial(peer.addr.clone()).unwrap();
    }
    while swarm.behaviour().status_valid_peers().len() < peers.len() {
        swarm.select_next_some().await;
    }
    let (calls, mut queue) = mpsc::channel(8);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = swarm.select_next_some() => {}
                Some(call) = queue.recv() => {
                    assert!(answer(swarm.behaviour_mut(), None, call).is_none());
                }
            }
        }
    });
    calls
}

fn target(peer: &Peer) -> Option<pb::PeerTarget> {
    Some(pb::PeerTarget {
        peer: wire_peer(Some(peer.id)),
        ..Default::default()
    })
}

/// Starts one RequestBlocksByRange. It gives the items, and how long they took.
fn blocks(
    calls: &Calls,
    peer: &Peer,
    start_slot: u64,
    count: u64,
    background: bool,
) -> JoinHandle<Answered> {
    let request = pb::RequestBlocksByRangeRequest {
        target: target(peer),
        start_slot,
        count,
        hello: None,
        background,
    };
    let (ask, wait) = parse_range(&request).unwrap();
    let calls = calls.clone();
    let begin = Instant::now();
    tokio::spawn(async move { (range_answer(&calls, ask, wait).await.0, begin.elapsed()) })
}

/// The same for RequestPayloadEnvelopesByRange.
fn envelopes(calls: &Calls, peer: &Peer, start_slot: u64, count: u64) -> JoinHandle<Answered> {
    let request = pb::RequestPayloadEnvelopesByRangeRequest {
        target: target(peer),
        start_slot,
        count,
        hello: None,
    };
    let (ask, wait) = parse_envelopes_range(&request).unwrap();
    let calls = calls.clone();
    let begin = Instant::now();
    tokio::spawn(async move {
        let items = envelopes_range_answer(&calls, ask, wait).await.0;
        (items, begin.elapsed())
    })
}

/// The chunks of an answer with no error.
fn chunks(items: &[pb::ResponseChunk]) -> usize {
    let bad = items
        .iter()
        .find(|i| !matches!(i.result, Some(Item::Chunk(_))));
    assert_eq!(bad, None);
    items.len()
}

fn code(items: &[pb::ResponseChunk]) -> ErrorCode {
    match items.last().and_then(|item| item.result.as_ref()) {
        Some(Item::Error(error)) => ErrorCode::try_from(error.code).unwrap(),
        other => panic!("no error: {other:?}"),
    }
}

/// `took` is `want`, and at most [`SLACK`] more.
#[track_caller]
fn assert_took(took: Duration, want: Duration) {
    assert!(
        took >= want && took < want + SLACK,
        "{took:?}, not {want:?}"
    );
}

/// The 226 slots of a column window (#2100): in the requests of 128 slots from before, and in those of
/// the backfill now. What counts is the slots that were asked, so an answer with no block counts too.
#[tokio::test(start_paused = true)]
async fn a_column_window_is_never_too_much_for_the_peer() {
    for (counts, background, waits) in [
        (&[128, 98][..], false, ASK_WINDOW),
        (&[96, 96, 34], true, 2 * (ASK_WINDOW + BACKGROUND_LAG)),
    ] {
        for full in [true, false] {
            let peer = Peer::strict(full).await;
            let calls = node(&[&peer]).await;
            let begin = Instant::now();
            let mut start = 100;
            for &count in counts {
                let (items, _) = blocks(&calls, &peer, start, count, background)
                    .await
                    .unwrap();
                let want = if full { count } else { 0 };
                assert_eq!(chunks(&items) as u64, want, "{count} of {counts:?}");
                start += count;
            }
            assert_eq!(peer.asked(), counts);
            assert_took(begin.elapsed(), waits);
        }
    }
}

/// The envelopes have a bucket of their own, with the same size.
#[tokio::test(start_paused = true)]
async fn envelopes_by_range_have_their_own_budget() {
    let peer = Peer::strict(true).await;
    let calls = node(&[&peer]).await;
    let (items, _) = blocks(&calls, &peer, 100, 128, false).await.unwrap();
    assert_eq!(chunks(&items), 128);
    let (items, took) = envelopes(&calls, &peer, GLOAS_SLOT, 128).await.unwrap();
    assert_eq!(chunks(&items), 128);
    assert_took(took, Duration::ZERO);
    let (items, took) = envelopes(&calls, &peer, GLOAS_SLOT + 128, 98)
        .await
        .unwrap();
    assert_eq!(chunks(&items), 98);
    assert!(took > 10 * SECOND, "{took:?}");
}

/// The time of an answer has room for a peer that spreads its quota evenly. The wait before the request
/// takes nothing from it.
#[tokio::test(start_paused = true)]
async fn a_peer_that_paces_its_blocks_gives_all_of_them() {
    let peer = Peer::new(|protocol, start, count| paced(protocol, start, count, PACE)).await;
    let calls = node(&[&peer]).await;
    // 80 ms for each chunk is past 10 s for the whole answer.
    let slow = Peer::new(|protocol, start, count| {
        paced(protocol, start, count, Duration::from_millis(80))
    })
    .await;
    let slow_calls = node(&[&slow]).await;
    for (calls, peer) in [(&calls, &peer), (&slow_calls, &slow)] {
        for start in [100, 228] {
            let (items, _) = blocks(calls, peer, start, 128, false).await.unwrap();
            assert_eq!(chunks(&items), 128);
        }
        let (items, _) = envelopes(calls, peer, GLOAS_SLOT, 128).await.unwrap();
        assert_eq!(chunks(&items), 128);
    }
}

/// A longer time for the answer is no longer time for a peer that sends nothing: 5 s for the first byte,
/// counted from the request, and 5 s for each chunk.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_is_given_up_on_time() {
    let stays = |parts| Steps { parts, stays: true };
    let silent = Peer::new(move |_, _, _| stays(Vec::new())).await;
    let calls = node(&[&silent]).await;
    let (items, took) = blocks(&calls, &silent, 100, 128, false).await.unwrap();
    assert_eq!(code(&items), ErrorCode::DeadlineExceeded);
    assert_took(took, 5 * SECOND);
    // It counts from the request, 11 s after the first one.
    let (items, took) = blocks(&calls, &silent, 100, 128, false).await.unwrap();
    assert_eq!(code(&items), ErrorCode::DeadlineExceeded);
    assert_took(took, ASK_WINDOW);
    assert_eq!(silent.asked(), [128, 128]);

    // 110 chunks take 11 s, and then nothing comes.
    let pace = Duration::from_millis(100);
    let stops = Peer::new(move |protocol, start, _| stays(paced(protocol, start, 110, pace).parts));
    let stops = stops.await;
    let calls = node(&[&stops]).await;
    let (items, took) = blocks(&calls, &stops, 100, 128, false).await.unwrap();
    assert_eq!(code(&items), ErrorCode::DeadlineExceeded);
    assert_took(took, 16 * SECOND);
    let (items, took) = envelopes(&calls, &stops, GLOAS_SLOT, 128).await.unwrap();
    assert_eq!(code(&items), ErrorCode::DeadlineExceeded);
    assert_eq!(items.len(), 111, "the envelopes that came, and the error");
    assert_took(took, 16 * SECOND);
}

/// The backfill used all that it may, and more of it waits. A short range at the head goes at once, and a
/// long one goes before the backfill that waited longer.
#[tokio::test(start_paused = true)]
async fn a_head_request_does_not_wait_behind_the_backfill() {
    let peer = Peer::strict(true).await;
    let calls = node(&[&peer]).await;
    let (items, _) = blocks(&calls, &peer, 100, 96, true).await.unwrap();
    assert_eq!(chunks(&items), 96);
    let backfill = blocks(&calls, &peer, 196, 96, true);
    tokio::time::sleep(SECOND).await;

    let (items, took) = blocks(&calls, &peer, 500, HEAD_RESERVE, false)
        .await
        .unwrap();
    assert_eq!(chunks(&items), 32);
    assert_took(took, Duration::ZERO);
    let (items, _) = blocks(&calls, &peer, 532, 64, false).await.unwrap();
    assert_eq!(chunks(&items), 64);
    assert_eq!(peer.asked(), [96, 32, 64]);
    assert_eq!(chunks(&backfill.await.unwrap().0), 96);
    assert_eq!(peer.asked(), [96, 32, 64, 96]);
}

/// Two answers can be open. A slow one of the backfill leaves the other one to the head.
#[tokio::test(start_paused = true)]
async fn the_backfill_leaves_one_answer_to_the_head() {
    let slow = Peer::new(|protocol, start, count| paced(protocol, start, count, PACE)).await;
    let peer = Peer::strict(true).await;
    let calls = node(&[&slow, &peer]).await;
    let first = blocks(&calls, &slow, 100, 96, true);
    tokio::time::sleep(SECOND).await;
    let second = blocks(&calls, &peer, 100, 96, true);
    tokio::time::sleep(SECOND).await;
    assert_eq!(peer.asked(), [] as [u64; 0]);
    let (items, took) = blocks(&calls, &peer, 500, 32, false).await.unwrap();
    assert_eq!(chunks(&items), 32);
    assert_took(took, Duration::ZERO);
    assert_eq!(chunks(&first.await.unwrap().0), 96);
    // 96 and the 32 of the head are more than the backfill may ask.
    assert_eq!(chunks(&second.await.unwrap().0), 96);
    assert_eq!(peer.asked(), [32, 96]);
}

/// cl-sync restarts: its open call ends, and so does the one that waits. The peer still counts the first
/// one, and the other one never goes out. Another peer has its own budget.
#[tokio::test(start_paused = true)]
async fn the_budget_outlives_its_caller() {
    let (peer, other) = (Peer::strict(true).await, Peer::strict(true).await);
    let calls = node(&[&peer, &other]).await;
    let open = blocks(&calls, &peer, 100, MAX_ASKED, false);
    let waits = blocks(&calls, &peer, 228, 64, false);
    tokio::time::sleep(SECOND).await;
    open.abort();
    waits.abort();

    let (items, took) = blocks(&calls, &other, 100, MAX_ASKED, false).await.unwrap();
    assert_eq!(chunks(&items), 128);
    assert_took(took, Duration::ZERO);
    let (items, took) = blocks(&calls, &peer, 100, MAX_ASKED, false).await.unwrap();
    assert_eq!(chunks(&items), 128);
    assert_took(took + SECOND, ASK_WINDOW);
    assert_eq!(peer.asked(), [128, 128]);
}

/// Other calls ask the same peer for one slot each 5 s, and each one puts the `large` call back. It ends
/// at the limit and asked nobody. When the others stop, the same call goes out.
async fn put_back_again_and_again(
    large: impl Fn(&Calls, &Peer) -> JoinHandle<Answered>,
    small: impl Fn(&Calls, &Peer) -> JoinHandle<Answered>,
) {
    let peer = Peer::strict(true).await;
    let calls = node(&[&peer]).await;
    let others = async {
        loop {
            assert_eq!(chunks(&small(&calls, &peer).await.unwrap().0), 1);
            tokio::time::sleep(5 * SECOND).await;
        }
    };
    let first = async {
        tokio::time::sleep(SECOND).await;
        large(&calls, &peer).await.unwrap()
    };
    let (items, took) = tokio::select! {
        () = others => unreachable!("they go on"),
        ended = tokio::time::timeout(100 * SECOND, first) => ended.expect("the wait has an end"),
    };
    assert_eq!(code(&items), ErrorCode::Overloaded);
    assert_eq!(items[0].peer, wire_peer(Some(peer.id)));
    assert_took(took, MAX_ASK_WAIT);
    assert!(peer.asked().iter().all(|count| *count == 1));

    let (items, took) = large(&calls, &peer).await.unwrap();
    assert!(chunks(&items) >= 96);
    assert!(took <= ASK_WINDOW + BACKGROUND_LAG + SLACK, "{took:?}");
}

#[tokio::test(start_paused = true)]
async fn a_background_call_that_is_put_back_again_and_again_ends() {
    put_back_again_and_again(
        |calls, peer| blocks(calls, peer, 100, 96, true),
        |calls, peer| blocks(calls, peer, 500, 1, false),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_envelope_call_that_is_put_back_again_and_again_ends() {
    put_back_again_and_again(
        |calls, peer| envelopes(calls, peer, GLOAS_SLOT, 128),
        |calls, peer| envelopes(calls, peer, GLOAS_SLOT + 200, 1),
    )
    .await;
}

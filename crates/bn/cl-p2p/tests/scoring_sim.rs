//! Scoring simulation: honest peers and one invalid sender on `MemoryTransport`.
//!
//! The CI subset is 50 slots, 25 honest peers and 1 invalid sender. Verdicts are reported
//! in-test: ACCEPT for archive messages, REJECT for the invalid sender.
//!
//! `hoodi_schedule_replay` plays a `schedule.jsonl` of `replay --gossip` (testkit):
//!
//! ```text
//! RVC_SCORING_SIM_SCHEDULE=out/schedule.jsonl RVC_SCORING_SIM_SLOTS=100 RVC_SCORING_SIM_OUT=out \
//!   cargo test --release --locked -p cl-p2p --test scoring_sim -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

/// The invalid sender crosses the graylist and is disconnected. Every honest peer stays above
/// the gossip threshold.
#[tokio::test]
async fn invalid_sender_graylisted() {
    let started = std::time::Instant::now();
    let report = scoring_sim::run(scoring_sim::CiSubset::default())
        .await
        .expect("the simulation runs");
    let elapsed = started.elapsed();
    println!("{}", report.summary);
    println!("csv_rows: {}", report.csv.lines().count());
    println!("elapsed_ms: {}", elapsed.as_millis());
    let tmp = std::env::var("CARGO_TARGET_TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let out = std::path::PathBuf::from(tmp).join("scoring_sim");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("scores.csv"), &report.csv).unwrap();
    std::fs::write(out.join("summary.txt"), format!("{}\n", report.summary)).unwrap();
    assert!(
        elapsed.as_secs() < 600,
        "the CI subset must finish in under 10 min, took {elapsed:?}"
    );
    assert!(
        report.invalid_min <= scoring_sim::GRAYLIST,
        "the invalid sender must cross {GRAYLIST}: min {min}",
        GRAYLIST = scoring_sim::GRAYLIST,
        min = report.invalid_min
    );
    assert!(
        report.invalid_disconnected,
        "the graylisted invalid sender must be disconnected"
    );
    assert!(
        report.invalid_banned,
        "GraylistWatch must ban the graylisted invalid sender"
    );
    assert_eq!(
        report.honest_connected,
        25,
        "every honest peer must stay connected, got {n}",
        n = report.honest_connected
    );
    assert!(
        report.honest_min > scoring_sim::GOSSIP,
        "every honest peer must stay above {GOSSIP}: min {min}",
        GOSSIP = scoring_sim::GOSSIP,
        min = report.honest_min
    );
    assert!(
        report.honest_peers >= 25,
        "the run needs at least 25 honest peers, got {n}",
        n = report.honest_peers
    );
    assert_eq!(
        report.slots,
        50,
        "the run must play 50 slots, played {n}",
        n = report.slots
    );
    let csv_slots: std::collections::BTreeSet<u64> = report
        .csv
        .lines()
        .skip(1)
        .filter_map(|line| line.split(',').nth(1)?.parse().ok())
        .collect();
    assert_eq!(
        csv_slots,
        (0..50).collect(),
        "the CSV must record every slot from 0 to 49, got {csv_slots:?}"
    );
    assert!(
        report.csv.lines().count() > 1,
        "the score time series CSV must have a header and rows"
    );
}

/// Plays the schedule in `RVC_SCORING_SIM_SCHEDULE`: its first `RVC_SCORING_SIM_SLOTS` slots, or
/// all of them. Writes `scores.csv` and `summary.txt` to `RVC_SCORING_SIM_OUT`, or to a folder in
/// the temporary directory.
#[tokio::test]
#[ignore = "needs a schedule.jsonl of `replay --gossip` in RVC_SCORING_SIM_SCHEDULE"]
async fn hoodi_schedule_replay() {
    let schedule = std::env::var_os("RVC_SCORING_SIM_SCHEDULE")
        .expect("RVC_SCORING_SIM_SCHEDULE names a schedule.jsonl");
    let slots = std::env::var("RVC_SCORING_SIM_SLOTS")
        .ok()
        .map(|n| n.parse().expect("RVC_SCORING_SIM_SLOTS is a number"));
    let out = std::env::var_os("RVC_SCORING_SIM_OUT").map_or_else(
        || std::env::temp_dir().join("scoring_sim_hoodi"),
        std::path::PathBuf::from,
    );
    let report = scoring_sim::run_schedule(schedule.as_ref(), slots)
        .await
        .expect("the schedule replays");
    println!("{}", report.summary);
    report.write(&out).expect("the report is written");
    assert_replay(&report);
}

/// A 5-slot schedule under two fork digests plays through the same runner. Its blocks are
/// larger than gossipsub's default message limit of 64 KiB, as those of Hoodi can be.
#[tokio::test]
async fn schedule_replay_graylists_the_invalid_sender() {
    let dir = tempfile::tempdir().unwrap();
    let schedule = dir.path().join("schedule.jsonl");
    std::fs::write(&schedule, scoring_sim::synthetic_schedule(5)).unwrap();
    let report = scoring_sim::run_schedule(&schedule, None)
        .await
        .expect("the schedule replays");
    report.write(dir.path()).unwrap();
    assert_replay(&report);
    assert_eq!(report.slots, 5, "every slot of the schedule must play");
    let summary = std::fs::read_to_string(dir.path().join("summary.txt")).unwrap();
    assert_eq!(summary.trim_end(), report.summary);
    let csv = std::fs::read_to_string(dir.path().join("scores.csv")).unwrap();
    let slots: std::collections::BTreeSet<&str> = csv
        .lines()
        .skip(1)
        .filter_map(|line| line.split(',').nth(1))
        .collect();
    assert_eq!(slots, ["100", "101", "102", "103", "104"].into());
}

/// The slot limit keeps the lowest slots. A schedule without a message and a bad line are errors.
#[test]
fn schedule_loader_limits_slots_and_refuses_bad_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("schedule.jsonl");
    let text = scoring_sim::synthetic_schedule(5);
    std::fs::write(&path, &text).unwrap();
    let all = scoring_sim::load_schedule(&path, None).unwrap();
    assert_eq!(all.len(), text.lines().count());
    let two = scoring_sim::load_schedule(&path, Some(2)).unwrap();
    assert_eq!(two[..], all[..two.len()], "the order of the file stays");
    assert_eq!(two.last().map(|m| m.slot), Some(101));
    assert!(scoring_sim::load_schedule(&path, Some(0)).is_err());

    std::fs::write(&path, text.replacen("beacon_block", "beacon_blob", 1)).unwrap();
    let err = scoring_sim::load_schedule(&path, None).unwrap_err();
    assert!(err.contains(":1:") && err.contains("beacon_blob"), "{err}");
}

fn assert_replay(report: &scoring_sim::Report) {
    let summary = &report.summary;
    assert!(report.invalid_min <= scoring_sim::GRAYLIST, "{summary}");
    assert!(report.invalid_disconnected, "{summary}");
    assert!(report.invalid_banned, "{summary}");
    assert_eq!(report.honest_connected, 25, "{summary}");
    assert!(report.honest_min > scoring_sim::GOSSIP, "{summary}");
}

mod scoring_sim {
    use cl_p2p::behaviour::{Behaviour, SpecBehaviourEvent};
    use cl_p2p::gossip::config::{max_message_size, message_id, topic_hash};
    use cl_p2p::gossip::{
        GossipConfig, Handled, IgnoreAll, IgnoreAllEvent, TopicSet, WireTransform,
    };
    use cl_p2p::peers::manager::GraylistWatch;
    use cl_p2p::peers::scoring::{
        thresholds, ScoreThresholds, Scoring, TopicParams, ACTIVE_VALIDATORS,
        DEFAULT_GOSSIP_THRESHOLD, DEFAULT_GRAYLIST_THRESHOLD,
    };
    use cl_p2p::testkit::{control, control_config};
    use consensus_types::caps::NetworkCaps;
    use consensus_types::Mainnet;
    use futures::future::select_all;
    use futures::{FutureExt as _, StreamExt as _};
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageAuthenticity, MessageId};
    use libp2p::identity::Keypair;
    use libp2p::swarm::SwarmEvent;
    use libp2p::{noise, Multiaddr, PeerId, Swarm, SwarmBuilder, Transport as _};
    use p2p_wire::gossip::{GossipKind, GossipTopic, SnappyTransform, TopicCaps};
    use prometheus_client::registry::Registry;
    use std::collections::{BTreeSet, HashSet};
    use std::io::BufRead as _;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// Graylist threshold of the current scoring config.
    pub const GRAYLIST: f64 = DEFAULT_GRAYLIST_THRESHOLD;
    /// Gossip threshold of the current scoring config.
    pub const GOSSIP: f64 = DEFAULT_GOSSIP_THRESHOLD;

    const HEARTBEAT: Duration = Duration::from_millis(100);
    const WAIT: Duration = Duration::from_secs(30);
    const DIGEST: [u8; 4] = [0xab, 0xcd, 0x00, 0x49];
    /// Honest peers of a schedule replay.
    const HONEST: usize = 25;

    /// The seeded CI subset.
    #[derive(Clone, Copy, Debug)]
    pub struct CiSubset {
        /// Honest simulated peers.
        pub honest: usize,
        /// Slots to replay.
        pub slots: u64,
        /// Seed of the invalid-sender draws.
        pub seed: u64,
        /// Fraction of slots in which the invalid sender publishes a mutated message.
        pub invalid_rate: f64,
    }

    impl Default for CiSubset {
        fn default() -> Self {
            Self {
                honest: 25,
                slots: 50,
                seed: 1607,
                invalid_rate: 1.0,
            }
        }
    }

    /// Outcome of one run.
    #[derive(Debug)]
    pub struct Report {
        /// Honest peer count.
        pub honest_peers: usize,
        /// Slots the run played.
        pub slots: u64,
        /// Lowest score of the invalid sender.
        pub invalid_min: f64,
        /// Lowest score of any honest peer.
        pub honest_min: f64,
        /// Whether the invalid sender was disconnected after graylisting.
        pub invalid_disconnected: bool,
        /// Whether GraylistWatch banned the invalid sender.
        pub invalid_banned: bool,
        /// Honest peers still connected at the end of the run.
        pub honest_connected: usize,
        /// Per-peer score time series.
        pub csv: String,
        /// Human-readable summary.
        pub summary: String,
    }

    impl Report {
        /// Writes `scores.csv` and `summary.txt` under `out`.
        pub fn write(&self, out: &Path) -> std::io::Result<()> {
            std::fs::create_dir_all(out)?;
            std::fs::write(out.join("scores.csv"), &self.csv)?;
            std::fs::write(out.join("summary.txt"), format!("{}\n", self.summary))
        }
    }

    /// One line of `schedule.jsonl`. The replay reads no other field.
    #[derive(serde::Deserialize)]
    struct ScheduleLine {
        topic: String,
        fork_digest: String,
        slot: u64,
        invalid: bool,
        payload: String,
    }

    /// One message of a schedule.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Scheduled {
        /// The topic, with its fork digest.
        pub topic: GossipTopic,
        /// Slot of the payload.
        pub slot: u64,
        /// Whether the invalid sender publishes it.
        pub invalid: bool,
        /// Snappy-compressed payload.
        pub payload: Vec<u8>,
    }

    type GossipPeer = Swarm<gossipsub::Behaviour<WireTransform>>;

    struct Sim {
        node: Swarm<Behaviour>,
        watch: GraylistWatch,
        honest: Vec<GossipPeer>,
        invalid: GossipPeer,
        topics: Vec<GossipTopic>,
        /// Ids of the messages that the invalid sender published.
        invalid_ids: Arc<Mutex<HashSet<MessageId>>>,
        /// Ids of the messages that the node gave a verdict.
        judged: HashSet<MessageId>,
        csv: String,
        honest_min: f64,
        invalid_min: f64,
        t0: Instant,
    }

    /// Runs the seeded simulation on `MemoryTransport`.
    pub async fn run(cfg: CiSubset) -> Result<Report, String> {
        if cfg.honest < 25 {
            return Err(format!("need at least 25 honest peers, got {}", cfg.honest));
        }
        let topic = GossipTopic::new(DIGEST, GossipKind::BeaconBlock);
        let mut sim = Sim::start(cfg.honest, vec![topic]).await?;
        sim.wait_mesh().await?;
        let mut rng = cfg.seed | 1;
        let mut played = 0u64;
        for slot in 0..cfg.slots {
            sim.play_slot(slot, cfg.invalid_rate, &mut rng).await?;
            sim.sample(slot);
            played += 1;
            sim.drive_graylist().await?;
        }
        if !sim.invalid_gone() {
            sim.finish_graylist().await?;
            sim.drive_graylist().await?;
        }
        Ok(sim.report(played))
    }

    /// Replays the first `slots` slots of the schedule at `path`, or all of them.
    ///
    /// The messages keep the order of the file. Each one waits for the verdict of the one before,
    /// not for its `offset_ns`. The invalid sender stops when the node has disconnected it.
    pub async fn run_schedule(path: &Path, slots: Option<u64>) -> Result<Report, String> {
        let messages = load_schedule(path, slots)?;
        let mut topics = Vec::new();
        for msg in &messages {
            if !topics.contains(&msg.topic) {
                topics.push(msg.topic);
            }
        }
        let snappy = SnappyTransform::new(caps());
        let mut sim = Sim::start(HONEST, topics).await?;
        sim.wait_subscribed().await?;
        for (i, msg) in messages.iter().enumerate() {
            let ssz = snappy
                .inbound(&msg.topic.to_string(), &msg.payload)
                .map_err(|e| format!("slot {} {}: {e}", msg.slot, msg.topic))?;
            if !msg.invalid {
                sim.deliver(Some(i % HONEST), msg.topic, ssz).await?;
            } else if !sim.invalid_gone() {
                sim.deliver(None, msg.topic, ssz).await?;
                sim.sample(msg.slot);
                sim.drive_graylist().await?;
            }
            if messages.get(i + 1).is_none_or(|next| next.slot != msg.slot) {
                sim.sample(msg.slot);
            }
        }
        let played: BTreeSet<u64> = messages.iter().map(|msg| msg.slot).collect();
        Ok(sim.report(played.len() as u64))
    }

    /// The messages of the `schedule.jsonl` at `path`, of its lowest `slots` slots when set.
    pub fn load_schedule(path: &Path, slots: Option<u64>) -> Result<Vec<Scheduled>, String> {
        let at = path.display();
        let file = std::fs::File::open(path).map_err(|e| format!("{at}: {e}"))?;
        let mut messages = Vec::new();
        for (i, line) in std::io::BufReader::new(file).lines().enumerate() {
            let msg = line
                .map_err(|e| e.to_string())
                .and_then(|line| parse_line(&line))
                .map_err(|e| format!("{at}:{}: {e}", i + 1))?;
            messages.push(msg);
        }
        if let Some(limit) = slots {
            let ids: BTreeSet<u64> = messages.iter().map(|msg| msg.slot).collect();
            let kept: BTreeSet<u64> = ids.into_iter().take(limit as usize).collect();
            messages.retain(|msg| kept.contains(&msg.slot));
        }
        if messages.is_empty() {
            return Err(format!("{at}: no message to replay"));
        }
        Ok(messages)
    }

    fn parse_line(line: &str) -> Result<Scheduled, String> {
        let line: ScheduleLine = serde_json::from_str(line).map_err(|e| e.to_string())?;
        let topic = format!("/eth2/{}/{}/ssz_snappy", line.fork_digest, line.topic);
        Ok(Scheduled {
            topic: GossipTopic::parse(&topic).map_err(|e| e.to_string())?,
            slot: line.slot,
            invalid: line.invalid,
            payload: data_encoding::HEXLOWER
                .decode(line.payload.as_bytes())
                .map_err(|e| format!("payload: {e}"))?,
        })
    }

    /// A `schedule.jsonl` of `slots` slots from slot 100, in the format of testkit's
    /// `write_plan`: a block and three columns a slot, each with an invalid twin. The fork digest
    /// changes at slot 103.
    pub fn synthetic_schedule(slots: u64) -> String {
        let snappy = SnappyTransform::new(caps());
        let mut rng = 1607;
        let mut out = String::new();
        for i in 0..slots {
            let slot = 100 + i;
            let digest = if i < 3 { "abcd0049" } else { "abcd0050" };
            for (k, topic) in [
                "beacon_block",
                "data_column_sidecar_3",
                "data_column_sidecar_4",
                "data_column_sidecar_127",
            ]
            .iter()
            .enumerate()
            {
                // Random bytes do not compress, so the block stays over 64 KiB on the wire.
                let len = if k == 0 { 80 * 1024 } else { 1024 };
                let mut ssz: Vec<u8> = (0..len).map(|_| (unit(&mut rng) * 256.0) as u8).collect();
                let offset = i * 12_000_000_000 + k as u64 * 1_000;
                for invalid in [false, true] {
                    if invalid {
                        ssz[len - 1] ^= 0xff;
                    }
                    let payload = snappy
                        .outbound(&format!("/eth2/{digest}/{topic}/ssz_snappy"), &ssz)
                        .expect("within the caps");
                    out.push_str(&format!(
                        "{{\"topic\":\"{topic}\",\"fork_digest\":\"{digest}\",\"slot\":{slot},\"root\":\"0x{slot:064x}\",\"offset_ns\":{},\"invalid\":{invalid},\"payload\":\"{}\"}}\n",
                        offset + u64::from(invalid),
                        data_encoding::HEXLOWER.encode(&payload)
                    ));
                }
            }
        }
        out
    }

    fn caps() -> TopicCaps {
        TopicCaps::gloas::<Mainnet>(&NetworkCaps::from_blob_schedule(21, &[]))
    }

    impl Sim {
        async fn start(honest_n: usize, topics: Vec<GossipTopic>) -> Result<Self, String> {
            let caps = caps();
            let mut gossip_cfg =
                GossipConfig::new(topics.clone(), caps.clone(), Duration::from_secs(60));
            gossip_cfg.heartbeat_interval = HEARTBEAT;
            gossip_cfg.heartbeat_initial_delay = HEARTBEAT;
            gossip_cfg.scoring = Scoring::new(
                1_000,
                32,
                thresholds(&ScoreThresholds::default()).map_err(|e| e.to_string())?,
            )
            .with_topics(TopicParams::gloas::<Mainnet>(1_000, ACTIVE_VALIDATORS));

            let mut registry = Registry::default();
            let gossip = IgnoreAll::new(&gossip_cfg, &mut registry)
                .map_err(|e| e.to_string())?
                .with_handler(Box::new(|_| Handled::Later));
            let key = Keypair::generate_secp256k1();
            let (req_resp, _) = control(&mut registry, control_config(None));
            let behaviour = Behaviour::new(key.public(), "rvc-scoring-sim".into(), req_resp)
                .with_gossip(gossip);
            let mut node = swarm(key, behaviour)?;
            node.listen_on("/memory/0".parse().map_err(|e| format!("{e}"))?)
                .map_err(|e| e.to_string())?;
            let addr = listen_addr(&mut node).await?;
            let watch = GraylistWatch::new(&node);

            let known = gossip_cfg.topic_set().map_err(|e| e.to_string())?;
            // The invalid sender joins first so the mesh keeps it when honest peers arrive.
            // It listens so honest peers can keep a mesh with it after the node grafts it out.
            let mut invalid = gossip_peer(Keypair::generate_secp256k1(), &known, &topics, &caps)?;
            invalid
                .listen_on("/memory/0".parse().map_err(|e| format!("{e}"))?)
                .map_err(|e| e.to_string())?;
            let invalid_addr = listen_addr(&mut invalid).await?;
            invalid.dial(addr.clone()).map_err(|e| e.to_string())?;
            let mut honest = Vec::new();
            let mut honest_addrs = Vec::new();
            for _ in 0..honest_n {
                let mut peer = gossip_peer(Keypair::generate_secp256k1(), &known, &topics, &caps)?;
                peer.listen_on("/memory/0".parse().map_err(|e| format!("{e}"))?)
                    .map_err(|e| e.to_string())?;
                honest_addrs.push(listen_addr(&mut peer).await?);
                peer.dial(addr.clone()).map_err(|e| e.to_string())?;
                // gossipsub grafts a peer with a negative score out of every mesh. The first
                // invalid message puts the sender below 0, and the graylist is far lower, so
                // later invalid messages reach the node through honest peers.
                peer.dial(invalid_addr.clone()).map_err(|e| e.to_string())?;
                honest.push(peer);
            }
            // Honest peers also mesh with each other. The node keeps about D peers, so a
            // star alone cannot give every honest peer a mesh peer to publish through.
            for i in 0..honest_n {
                let next = honest_addrs[(i + 1) % honest_n].clone();
                let skip = honest_addrs[(i + 2) % honest_n].clone();
                honest[i].dial(next).map_err(|e| e.to_string())?;
                honest[i].dial(skip).map_err(|e| e.to_string())?;
            }

            let mut sim = Self {
                node,
                watch,
                honest,
                invalid,
                topics,
                invalid_ids: Arc::default(),
                judged: HashSet::new(),
                csv: "t_ms,slot,peer,role,score\n".into(),
                honest_min: f64::INFINITY,
                invalid_min: f64::INFINITY,
                t0: Instant::now(),
            };
            sim.wait_connected(honest_n + 1).await?;
            Ok(sim)
        }

        fn report(self, slots: u64) -> Report {
            let disconnected = self.invalid_gone();
            let banned = self.node.behaviour().bans.is_banned(&self.invalid_id());
            let honest_connected = self
                .honest
                .iter()
                .filter(|peer| self.node.is_connected(peer.local_peer_id()))
                .count();
            let summary = format!(
                "scoring_sim slots={slots} honest={} honest_min={:.3} invalid_min={:.3} disconnected={disconnected} banned={banned}",
                self.honest.len(), self.honest_min, self.invalid_min
            );
            Report {
                honest_peers: self.honest.len(),
                slots,
                invalid_min: self.invalid_min,
                honest_min: self.honest_min,
                invalid_disconnected: disconnected,
                invalid_banned: banned,
                honest_connected,
                csv: self.csv,
                summary,
            }
        }

        fn invalid_id(&self) -> PeerId {
            *self.invalid.local_peer_id()
        }

        fn gossip(&self) -> &IgnoreAll {
            self.node
                .behaviour()
                .gossipsub
                .as_ref()
                .expect("gossip is on")
        }

        fn gossip_mut(&mut self) -> &mut IgnoreAll {
            self.node
                .behaviour_mut()
                .gossipsub
                .as_mut()
                .expect("gossip is on")
        }

        fn invalid_gone(&self) -> bool {
            !self.node.is_connected(&self.invalid_id())
        }

        async fn wait_connected(&mut self, n: usize) -> Result<(), String> {
            self.until("connections", |sim| sim.node.connected_peers().count() >= n)
                .await
        }

        /// Every peer knows that the node subscribes to each topic, so a publish reaches it.
        async fn wait_subscribed(&mut self) -> Result<(), String> {
            let node = *self.node.local_peer_id();
            self.until("subscriptions of the node", |sim| {
                std::iter::once(&sim.invalid)
                    .chain(&sim.honest)
                    .all(|peer| {
                        peer.behaviour()
                            .all_peers()
                            .any(|(id, topics)| *id == node && topics.len() == sim.topics.len())
                    })
            })
            .await
        }

        async fn wait_mesh(&mut self) -> Result<(), String> {
            let hash = topic_hash(&self.topics[0]);
            let invalid = self.invalid_id();
            self.until("invalid sender in the mesh", |sim| {
                sim.gossip()
                    .gossipsub()
                    .mesh_peers(&hash)
                    .any(|p| *p == invalid)
                    && sim.invalid.behaviour().mesh_peers(&hash).next().is_some()
            })
            .await?;
            self.until("honest peers in a mesh", |sim| {
                sim.honest
                    .iter()
                    .all(|peer| peer.behaviour().mesh_peers(&hash).next().is_some())
            })
            .await
        }

        async fn wait_publisher(
            &mut self,
            honest: Option<usize>,
            topic: GossipTopic,
        ) -> Result<(), String> {
            let hash = topic_hash(&topic);
            self.until("publisher mesh", |sim| match honest {
                Some(i) => sim.honest[i].behaviour().mesh_peers(&hash).next().is_some(),
                None => {
                    sim.invalid_gone() || sim.invalid.behaviour().mesh_peers(&hash).next().is_some()
                }
            })
            .await
        }

        async fn play_slot(&mut self, slot: u64, rate: f64, rng: &mut u64) -> Result<(), String> {
            let honest_i = (slot as usize) % self.honest.len();
            let payload = format!("archive-slot-{slot}").into_bytes();
            let topic = self.topics[0];
            self.deliver(Some(honest_i), topic, payload).await?;
            if !self.invalid_gone() && rate > 0.0 && unit(rng) < rate {
                let bad = format!("invalid-slot-{slot}").into_bytes();
                self.deliver(None, topic, bad).await?;
            }
            Ok(())
        }

        /// Publishes `ssz` from an honest peer, or from the invalid sender for `None`, and waits
        /// for the verdict of the node.
        async fn deliver(
            &mut self,
            honest: Option<usize>,
            topic: GossipTopic,
            ssz: Vec<u8>,
        ) -> Result<(), String> {
            self.wait_publisher(honest, topic).await?;
            let peer = match honest {
                Some(i) => &mut self.honest[i],
                None => &mut self.invalid,
            };
            let id = peer
                .behaviour_mut()
                .publish(IdentTopic::new(topic.to_string()), ssz)
                .map_err(|e| format!("publish on {topic}: {e}"))?;
            if honest.is_none() {
                self.invalid_ids
                    .lock()
                    .expect("invalid ids")
                    .insert(id.clone());
            }
            self.until("verdict", |sim| sim.judged.contains(&id)).await
        }

        async fn finish_graylist(&mut self) -> Result<(), String> {
            let invalid = self.invalid_id();
            let deadline = Instant::now() + WAIT;
            while !self.gossip().is_graylisted(&invalid) {
                if Instant::now() > deadline {
                    return Err(format!(
                        "invalid sender score {} did not cross {GRAYLIST}",
                        self.score(&invalid)
                    ));
                }
                // Extra invalid publishes if the mesh dropped the first ones.
                let n = self.judged.len();
                let bad = format!("invalid-extra-{n}").into_bytes();
                self.deliver(None, self.topics[0], bad).await?;
            }
            Ok(())
        }

        async fn drive_graylist(&mut self) -> Result<(), String> {
            if self.invalid_gone() {
                return Ok(());
            }
            let invalid = self.invalid_id();
            if !self.gossip().is_graylisted(&invalid) {
                return Ok(());
            }
            let deadline = Instant::now() + WAIT;
            while !self.invalid_gone() {
                if Instant::now() > deadline {
                    return Err("GraylistWatch did not disconnect the invalid sender".into());
                }
                let _ = self.watch.check(&mut self.node);
                self.drive_once().await;
            }
            Ok(())
        }

        fn sample(&mut self, slot: u64) {
            let t_ms = self.t0.elapsed().as_millis();
            for peer in self.honest.iter() {
                let id = *peer.local_peer_id();
                let score = self.score(&id);
                self.honest_min = self.honest_min.min(score);
                self.csv
                    .push_str(&format!("{t_ms},{slot},{id},honest,{score:.6}\n"));
            }
            let id = self.invalid_id();
            let score = self.score(&id);
            self.invalid_min = self.invalid_min.min(score);
            self.csv
                .push_str(&format!("{t_ms},{slot},{id},invalid,{score:.6}\n"));
        }

        fn score(&self, peer: &PeerId) -> f64 {
            self.gossip().gossipsub().peer_score(peer).unwrap_or(0.0)
        }

        async fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) -> Result<(), String> {
            let deadline = Instant::now() + WAIT;
            while !done(self) {
                if Instant::now() > deadline {
                    return Err(format!("no {what}"));
                }
                self.drive_once().await;
            }
            Ok(())
        }

        async fn drive_once(&mut self) {
            let invalid_ids = self.invalid_ids.clone();
            self.drain_node();
            while let Some(Some(event)) = self.invalid.next().now_or_never() {
                report_peer(&mut self.invalid, event, &invalid_ids);
            }
            for peer in &mut self.honest {
                while let Some(Some(event)) = peer.next().now_or_never() {
                    report_peer(peer, event, &invalid_ids);
                }
            }
            tokio::select! {
                event = self.node.select_next_some() => self.on_node(event),
                event = self.invalid.select_next_some() => {
                    report_peer(&mut self.invalid, event, &invalid_ids);
                }
                _ = async {
                    let futs = self.honest.iter_mut().map(|p| p.select_next_some().boxed());
                    let (event, i, _) = select_all(futs).await;
                    report_peer(&mut self.honest[i], event, &invalid_ids);
                } => {}
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            self.drain_node();
        }

        fn drain_node(&mut self) {
            while let Some(Some(event)) = self.node.next().now_or_never() {
                self.on_node(event);
            }
        }

        fn on_node(&mut self, event: SwarmEvent<SpecBehaviourEvent<Mainnet>>) {
            if let SwarmEvent::Behaviour(SpecBehaviourEvent::Gossipsub(IgnoreAllEvent::Handed {
                source,
                message_id,
                ..
            })) = event
            {
                let acceptance = verdict(&message_id, &self.invalid_ids);
                let _ = self.gossip_mut().report(&message_id, &source, acceptance);
                self.judged.insert(message_id);
            }
        }
    }

    fn verdict(id: &MessageId, invalid: &Mutex<HashSet<MessageId>>) -> MessageAcceptance {
        if invalid.lock().expect("invalid ids").contains(id) {
            MessageAcceptance::Reject
        } else {
            MessageAcceptance::Accept
        }
    }

    fn report_peer(
        peer: &mut GossipPeer,
        event: SwarmEvent<gossipsub::Event>,
        invalid: &Mutex<HashSet<MessageId>>,
    ) {
        if let SwarmEvent::Behaviour(gossipsub::Event::Message {
            propagation_source,
            message_id,
            ..
        }) = event
        {
            let acceptance = verdict(&message_id, invalid);
            let _ = peer.behaviour_mut().report_message_validation_result(
                &message_id,
                &propagation_source,
                acceptance,
            );
        }
    }

    fn swarm<B: libp2p::swarm::NetworkBehaviour>(
        key: Keypair,
        behaviour: B,
    ) -> Result<Swarm<B>, String> {
        let swarm = SwarmBuilder::with_existing_identity(key)
            .with_tokio()
            .with_other_transport(memory_transport)
            .map_err(|e| e.to_string())?
            .with_behaviour(|_| behaviour)
            .expect("behaviour")
            .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
            .build();
        Ok(swarm)
    }

    fn memory_transport(
        key: &Keypair,
    ) -> Result<
        libp2p::core::transport::Boxed<(PeerId, libp2p::core::muxing::StreamMuxerBox)>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(MemoryTransport::default()
            .upgrade(Version::V1)
            .authenticate(noise::Config::new(key)?)
            .multiplex(libp2p::yamux::Config::default())
            .boxed())
    }

    fn gossip_peer(
        key: Keypair,
        topics: &TopicSet,
        subscribed: &[GossipTopic],
        caps: &TopicCaps,
    ) -> Result<GossipPeer, String> {
        let config = gossipsub::ConfigBuilder::default()
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .validate_messages()
            .message_id_fn(message_id)
            .max_transmit_size(max_message_size())
            .heartbeat_interval(HEARTBEAT)
            .heartbeat_initial_delay(HEARTBEAT)
            .build()
            .map_err(|e| e.to_string())?;
        let transform = WireTransform::shared(SnappyTransform::new(caps.clone()), topics.clone());
        let mut behaviour = gossipsub::Behaviour::new_with_transform(
            MessageAuthenticity::Anonymous,
            config,
            transform,
        )
        .map_err(|e| e.to_string())?;
        for topic in subscribed {
            behaviour
                .subscribe(&IdentTopic::new(topic.to_string()))
                .map_err(|e| e.to_string())?;
        }
        swarm(key, behaviour)
    }

    async fn listen_addr<B: libp2p::swarm::NetworkBehaviour>(
        node: &mut Swarm<B>,
    ) -> Result<Multiaddr, String> {
        let deadline = Instant::now() + WAIT;
        loop {
            if Instant::now() > deadline {
                return Err("no listen address".into());
            }
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                return Ok(address);
            }
        }
    }

    fn unit(state: &mut u64) -> f64 {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((*state >> 11) as f64) / ((1u64 << 53) as f64)
    }
}

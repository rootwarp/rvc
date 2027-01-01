//! Slot-correlated head and payload-status comparison; missing evidence never matches.
//!
//! The head roots and the payload statuses have separate results. The roots need no status. The
//! status of a Beacon API reference comes from its `head_v2` events, because its head header has
//! none.
//!
//! Two nodes import a payload some milliseconds apart, so two statuses that differ at one read
//! are no divergence. A status mismatch is a difference that a second read of both sides, in the
//! same slot and for the same head, still shows.
use consensus_types::primitives::Root;
use serde::{Deserialize, Serialize};

/// Gloas fork-choice head status, not an Engine API validation verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PayloadStatus {
    /// The head has no selected execution payload.
    Empty,
    /// The head's execution payload is selected.
    Full,
}

/// The status of one head: from the read that gave that head, or from a `head_v2` event. It is
/// evidence for the head with its slot and its root only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadSnapshot {
    /// Head block slot (may precede the polling slot after an empty slot).
    pub slot: u64,
    /// Head beacon block root.
    pub root: Root,
    /// This head's FULL/EMPTY selection.
    pub status: PayloadStatus,
}

/// An observed SSE transition: the status of the head with this slot and this root, at the time
/// of the event. The API permits a later change without an event, so the comparison uses an event
/// only for the sampled head of a live connection, and gives the status its own result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadEvent {
    /// Slot carried by the event.
    pub slot: u64,
    /// Beacon block root carried by the event.
    pub root: Root,
    /// Selection at the observed transition, not necessarily the current selection.
    pub status: PayloadStatus,
}

impl From<HeadEvent> for HeadSnapshot {
    fn from(event: HeadEvent) -> Self {
        Self {
            slot: event.slot,
            root: event.root,
            status: event.status,
        }
    }
}

/// Why the roots (`gap`) or the statuses (`status_gap`) of a sample have no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadGap {
    /// Lag exceeds the comparison gate.
    Lag,
    /// The shared sample is invalid or incomplete.
    Sample,
    /// The two heads are at different slots, so their roots are roots of different blocks.
    Slot,
    /// Status only: the two head roots differ, so the statuses are of different blocks.
    Head,
    /// Status only: we have no status for our sampled head (the payload is pending).
    Ours,
    /// Status only: the reference has no status for its sampled head, from the read or an event.
    Reference,
    /// Status only: neither side has a status for its sampled head.
    Both,
}

/// Shared head-diff JSONL record. `match` is the result of the roots and `status_match` is the
/// result of the statuses. Each is null unless its `compared` field is true.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadRecord {
    /// Polling slot, not either head's slot.
    pub slot: u64,
    /// Signed reference-minus-ours lag from the shared head-lag sample.
    pub lag: Option<i64>,
    /// Our sampled beacon head root.
    pub head_ours: Option<Root>,
    /// Reference sampled beacon head root.
    pub head_ref: Option<Root>,
    /// Our matching snapshot's status, if available.
    pub status_ours: Option<PayloadStatus>,
    /// The reference current read's status, if available.
    pub status_ref: Option<PayloadStatus>,
    /// Whether the head roots were compared: a complete sample, in the lag gate, at one slot.
    pub compared: bool,
    /// True/false only for compared head roots.
    pub r#match: Option<bool>,
    /// Why the head roots were not compared.
    pub gap: Option<HeadGap>,
    /// Whether the statuses were compared: equal head roots, and a status on both sides.
    #[serde(default)]
    pub status_compared: bool,
    /// True/false only for compared statuses. A missing status is never a match.
    #[serde(default)]
    pub status_match: Option<bool>,
    /// Why the statuses were not compared.
    #[serde(default)]
    pub status_gap: Option<HeadGap>,
    /// Only with `status_match` false: whether the second read of both sides, in the same slot
    /// and for the same head, still gave two different statuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_confirmed: Option<bool>,
}

impl HeadRecord {
    /// Two different head roots at one slot, not a gap.
    pub fn is_mismatch(&self) -> bool {
        self.r#match == Some(false)
    }

    /// Two different statuses of one head at this read, not a gap. It counts as a mismatch
    /// of the run only when `status_confirmed` is true.
    pub fn is_status_mismatch(&self) -> bool {
        self.status_match == Some(false)
    }
}

/// Compare the head roots of the shared sample, and then the statuses. A status counts only
/// when it is for the sampled head of its side (same slot and root).
pub fn compare_head(
    sample: &crate::head_lag::Sample,
    ours: Option<HeadSnapshot>,
    reference: Option<HeadSnapshot>,
) -> HeadRecord {
    let heads = sample.ours.as_ref().zip(sample.reference.as_ref());
    let sample_ok = sample.gap.is_none()
        && heads.is_some_and(|(a, b)| {
            sample
                .lag
                .is_some_and(|lag| i128::from(lag) == i128::from(b.slot) - i128::from(a.slot))
        });
    let gap = if !sample_ok {
        Some(HeadGap::Sample)
    } else if sample.lag.is_some_and(|lag| lag > 2) {
        Some(HeadGap::Lag)
    } else if sample.lag != Some(0) {
        Some(HeadGap::Slot)
    } else {
        None
    };
    let matches = heads
        .filter(|_| gap.is_none())
        .map(|(a, b)| a.root == b.root);
    let status = |snapshot: Option<HeadSnapshot>, head: &Option<crate::head_lag::Head>| {
        snapshot
            .zip(head.as_ref())
            .filter(|(a, b)| a.slot == b.slot && a.root == b.root)
            .map(|(a, _)| a.status)
    };
    let status_ours = status(ours, &sample.ours);
    let status_ref = status(reference, &sample.reference);
    let status_gap = match (gap, matches, status_ours, status_ref) {
        (Some(gap), ..) => Some(gap),
        (None, Some(true), Some(_), Some(_)) => None,
        (None, Some(true), None, Some(_)) => Some(HeadGap::Ours),
        (None, Some(true), Some(_), None) => Some(HeadGap::Reference),
        (None, Some(true), None, None) => Some(HeadGap::Both),
        (None, ..) => Some(HeadGap::Head),
    };
    HeadRecord {
        slot: sample.slot,
        lag: sample.lag,
        head_ours: sample.ours.as_ref().map(|h| h.root),
        head_ref: sample.reference.as_ref().map(|h| h.root),
        status_ours,
        status_ref,
        compared: gap.is_none(),
        r#match: matches,
        gap,
        status_compared: status_gap.is_none(),
        status_match: status_gap.is_none().then(|| status_ours == status_ref),
        status_gap,
        status_confirmed: None,
    }
}

/// The pause before the second read that confirms two different statuses. No second read starts
/// when this pause ends after the slot.
pub const STATUS_CONFIRM_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

/// Invalid event, stream configuration, or shared head evidence (content is redacted).
#[derive(Debug, thiserror::Error)]
#[error("invalid head comparison evidence or stream configuration")]
pub struct HeadError;

/// One connection's bounded SSE parser and latest head. Disconnect discards all evidence.
#[derive(Default)]
pub struct HeadEvents {
    parser: crate::collector::SseParser,
    current: Option<HeadEvent>,
    connected: bool,
}
impl HeadEvents {
    /// Begin a new connection; neither a partial frame nor an old head can cross it.
    pub fn reconnected(&mut self) {
        self.disconnected();
        self.connected = true;
    }
    /// Invalidate immediately on EOF, timeout, transport failure or dropped input.
    pub fn disconnected(&mut self) {
        self.current = None;
        self.parser = Default::default();
        self.connected = false;
    }
    /// The most recent valid event on this connection only.
    pub fn snapshot(&self) -> Option<HeadEvent> {
        self.current.clone()
    }
    /// Decode recorded or live chunks. Invalid subscribed events invalidate the old head.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), HeadError> {
        if !self.connected {
            return Err(HeadError);
        }
        let result = self.consume(chunk);
        if result.is_err() {
            self.disconnected();
        }
        result
    }
    fn consume(&mut self, chunk: &[u8]) -> Result<(), HeadError> {
        for event in self.parser.feed(chunk).map_err(|_| HeadError)? {
            if event.event != "head_v2" {
                // This connection requested only head_v2. A legacy/misrouted event is not
                // evidence that the last FULL/EMPTY selection remains current.
                return Err(HeadError);
            }
            #[derive(Deserialize)]
            struct Event {
                version: String,
                data: Data,
            }
            #[derive(Deserialize)]
            struct Data {
                slot: String,
                block: String,
                payload_status: PayloadStatus,
            }
            let event: Event = serde_json::from_str(&event.data).map_err(|_| HeadError)?;
            if !matches!(
                event.version.as_str(),
                "phase0"
                    | "altair"
                    | "bellatrix"
                    | "capella"
                    | "deneb"
                    | "electra"
                    | "fulu"
                    | "gloas"
            ) || event.data.slot.is_empty()
                || !event.data.slot.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(HeadError);
            }
            let root = super::api_root(&event.data.block).ok_or(HeadError)?;
            self.current = Some(HeadEvent {
                slot: event.data.slot.parse().map_err(|_| HeadError)?,
                root: Root::from(root),
                status: event.data.payload_status,
            });
        }
        Ok(())
    }
}

/// Owned head_v2 subscription. Drop cancels the bounded reader and invalidates cached evidence.
pub struct HeadStream {
    current: tokio::sync::watch::Receiver<Option<HeadEvent>>,
    task: tokio::task::JoinHandle<()>,
    publish: tokio::sync::watch::Sender<Option<HeadEvent>>,
}
impl HeadStream {
    /// Subscribe on the existing owner-checked loopback/tunnel URL, with bounded deadlines.
    pub fn start(
        url: crate::collector::ReferenceApiUrl,
        request_timeout: std::time::Duration,
        idle_timeout: std::time::Duration,
    ) -> Result<Self, HeadError> {
        if request_timeout.is_zero() || idle_timeout.is_zero() {
            return Err(HeadError);
        }
        let (publish, current) = tokio::sync::watch::channel(None);
        let sender = publish.clone();
        let task = tokio::spawn(async move {
            use http_body_util::BodyExt;
            let mut delay = std::time::Duration::from_secs(1);
            loop {
                let mut events = HeadEvents::default();
                if let Ok(mut body) = crate::collector::open_stream(
                    &url,
                    "/eth/v1/events?topics=head_v2",
                    request_timeout,
                )
                .await
                {
                    events.reconnected();
                    let mut received = false;
                    while let Ok(Some(Ok(frame))) =
                        tokio::time::timeout(idle_timeout, body.frame()).await
                    {
                        let Ok(chunk) = frame.into_data() else {
                            continue;
                        };
                        if events.feed(&chunk).is_err() {
                            break;
                        }
                        let snapshot = events.snapshot();
                        received |= snapshot.is_some();
                        sender.send_replace(snapshot);
                    }
                    if received {
                        delay = std::time::Duration::from_secs(1);
                    }
                }
                // Publish loss before backoff, not only after the next connection succeeds.
                sender.send_replace(None);
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(30));
            }
        });
        Ok(Self {
            current,
            task,
            publish,
        })
    }
    /// Latest observed transition on this connection; never proof of current status.
    pub fn snapshot(&self) -> Option<HeadEvent> {
        self.current.borrow().clone()
    }
    /// Observe readiness and connection-loss changes without polling or timing sleeps.
    pub fn updates(&self) -> tokio::sync::watch::Receiver<Option<HeadEvent>> {
        self.current.clone()
    }
}
impl Drop for HeadStream {
    fn drop(&mut self) {
        self.publish.send_replace(None);
        self.task.abort();
    }
}

impl PayloadStatus {
    pub(crate) fn from_wire(value: i32) -> Result<Self, HeadError> {
        match ethswarm_proto::chain::HeadPayloadStatus::try_from(value) {
            Ok(ethswarm_proto::chain::HeadPayloadStatus::Empty) => Ok(Self::Empty),
            Ok(ethswarm_proto::chain::HeadPayloadStatus::Full) => Ok(Self::Full),
            _ => Err(HeadError),
        }
    }
}

/// A finite comparison run, including its shared head-lag statistics. The head roots and the
/// statuses have separate counts.
#[derive(Debug, Serialize)]
pub struct HeadSummary {
    /// Planned samples successfully written.
    pub samples: u64,
    /// Samples whose head roots were compared.
    pub compared: u64,
    /// Compared samples with two different head roots.
    pub mismatches: u64,
    /// Samples whose head roots were not compared, without the skipped ones.
    pub gaps: u64,
    /// Samples deliberately skipped because lag exceeds two slots.
    pub skipped: u64,
    /// Samples whose statuses were compared.
    pub status_compared: u64,
    /// Samples with two different statuses of one head that the second read confirmed.
    pub status_mismatches: u64,
    /// Samples with two different statuses that the second read did not confirm: the statuses
    /// were equal then, the head was another one, or there was no second read in the slot.
    pub status_unconfirmed: u64,
    /// Samples whose statuses were not compared.
    pub status_gaps: u64,
    /// No head root was compared: the run says nothing about the heads.
    pub nothing_compared: bool,
    /// No status was compared: the run says nothing about the payload status.
    pub status_not_compared: bool,
    /// Run-wide statistics from the very same observations.
    pub lag: crate::head_lag::Summary,
}
impl HeadSummary {
    /// A root mismatch or a confirmed status mismatch=1; missing/skipped/unconfirmed/no
    /// comparison=2; complete match=0.
    pub fn exit_code(&self) -> u8 {
        if self.mismatches > 0 || self.status_mismatches > 0 {
            1
        } else if self.gaps > 0
            || self.skipped > 0
            || self.status_gaps > 0
            || self.status_unconfirmed > 0
            || self.compared == 0
        {
            2
        } else {
            0
        }
    }
}

struct HeadSink<'a, L, H, O, R, C, P> {
    lag: &'a mut L,
    head: &'a mut H,
    events: &'a HeadStream,
    ours: &'a O,
    reference: &'a R,
    clock: &'a C,
    pause: &'a P,
    schedule: crate::head_lag::SlotSchedule,
    samples: u64,
    compared: u64,
    mismatches: u64,
    gaps: u64,
    skipped: u64,
    status_compared: u64,
    status_mismatches: u64,
    status_unconfirmed: u64,
}
impl<L, H, O, R, C, P> HeadSink<'_, L, H, O, R, C, P>
where
    O: crate::head_lag::HeadSource,
    R: crate::head_lag::HeadSource,
    C: crate::collector::Clock,
    P: crate::collector::Pause,
{
    fn compare(&self, sample: &crate::head_lag::Sample) -> HeadRecord {
        let current = |head: &Option<crate::head_lag::Head>| {
            head.as_ref().and_then(|head| {
                head.payload_status.map(|status| HeadSnapshot {
                    slot: head.slot,
                    root: head.root,
                    status,
                })
            })
        };
        // The status of the sampled read comes first. A Beacon API header has none: then the
        // last head_v2 event of the live connection is the status, if it is for the sampled head.
        let reference =
            current(&sample.reference).or_else(|| self.events.snapshot().map(HeadSnapshot::from));
        compare_head(sample, current(&sample.ours), reference)
    }

    /// Read both sides once more after [`STATUS_CONFIRM_PAUSE`], in the slot of `first` only: no
    /// read starts when the pause ends after that slot, the read is cancelled at the end of the
    /// slot, and an answer that comes later is not taken. True only when both heads are the heads
    /// of `first` and the statuses still differ.
    async fn still_differs(&self, first: &HeadRecord) -> bool {
        let now = || std::time::Duration::from_nanos(self.clock.now().wall_ns);
        let Ok(end) = self.schedule.slot_end(first.slot) else {
            return false;
        };
        if now().saturating_add(STATUS_CONFIRM_PAUSE) >= end {
            return false;
        }
        self.pause.pause(STATUS_CONFIRM_PAUSE).await;
        let Some(left) = end.checked_sub(now()).filter(|left| !left.is_zero()) else {
            return false;
        };
        let again = tokio::select! {
            biased;
            again = crate::head_lag::observe(first.slot, self.ours, self.reference) => again,
            () = self.pause.pause(left) => return false,
        };
        if now() >= end {
            return false;
        }
        let second = self.compare(&again);
        second.is_status_mismatch()
            && second.head_ours == first.head_ours
            && second.head_ref == first.head_ref
    }
}
impl<L, H, O, R, C, P> crate::head_lag::SampleSink for HeadSink<'_, L, H, O, R, C, P>
where
    L: tokio::io::AsyncWrite + Unpin,
    H: tokio::io::AsyncWrite + Unpin,
    O: crate::head_lag::HeadSource,
    R: crate::head_lag::HeadSource,
    C: crate::collector::Clock,
    P: crate::collector::Pause,
{
    async fn record(
        &mut self,
        sample: &crate::head_lag::Sample,
    ) -> Result<(), crate::head_lag::Error> {
        let mut record = self.compare(sample);
        if record.is_status_mismatch() {
            record.status_confirmed = Some(self.still_differs(&record).await);
        }
        crate::head_lag::write_jsonl(self.lag, sample).await?;
        crate::head_lag::write_jsonl(self.head, &record).await?;
        self.samples += 1;
        self.compared += u64::from(record.compared);
        self.mismatches += u64::from(record.is_mismatch());
        self.skipped += u64::from(record.gap == Some(HeadGap::Lag));
        self.gaps += u64::from(record.gap.is_some_and(|gap| gap != HeadGap::Lag));
        self.status_compared += u64::from(record.status_compared);
        self.status_mismatches += u64::from(record.status_confirmed == Some(true));
        self.status_unconfirmed += u64::from(record.status_confirmed == Some(false));
        Ok(())
    }
}

/// Use the shared sampler for lag, head-root and payload-status comparisons.
/// The head roots are compared without a status. The status of our side is the one of the sampled
/// read. The status of the reference is the one of its read, or else of the last `head_v2` event
/// of `events` for the sampled head. A side without a status is a status gap, never a match.
/// Two statuses that differ are read once more after [`STATUS_CONFIRM_PAUSE`], in the same slot:
/// only a difference that is still there for the same head is a status mismatch. That read ends
/// with the slot, so it does not move the sample of the next slot.
/// The output tuple is `(lag_samples, head_comparisons)`. Drops cancel in-flight reads;
/// the caller owns the SSE stream and its shutdown lifetime.
pub async fn run_head(
    config: crate::head_lag::RunConfig,
    ours: &impl crate::head_lag::HeadSource,
    reference: &impl crate::head_lag::HeadSource,
    events: &HeadStream,
    clock: &impl crate::collector::Clock,
    pause: &impl crate::collector::Pause,
    outputs: (
        &mut (impl tokio::io::AsyncWrite + Unpin),
        &mut (impl tokio::io::AsyncWrite + Unpin),
    ),
) -> Result<HeadSummary, crate::head_lag::Error> {
    let mut sink = HeadSink {
        lag: outputs.0,
        head: outputs.1,
        events,
        ours,
        reference,
        clock,
        pause,
        schedule: config.schedule,
        samples: 0,
        compared: 0,
        mismatches: 0,
        gaps: 0,
        skipped: 0,
        status_compared: 0,
        status_mismatches: 0,
        status_unconfirmed: 0,
    };
    let lag =
        crate::head_lag::run_with_sink(config, ours, reference, clock, pause, &mut sink).await?;
    Ok(HeadSummary {
        samples: sink.samples,
        compared: sink.compared,
        mismatches: sink.mismatches,
        gaps: sink.gaps,
        skipped: sink.skipped,
        status_compared: sink.status_compared,
        status_mismatches: sink.status_mismatches,
        status_unconfirmed: sink.status_unconfirmed,
        status_gaps: sink.samples - sink.status_compared,
        nothing_compared: sink.compared == 0,
        status_not_compared: sink.status_compared == 0,
        lag,
    })
}

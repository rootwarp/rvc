//! The import of the blocks that gossip accepts.
//!
//! A block is imported after its ACCEPT, and its verdict does not wait for the import:
//!
//! 1. After the VALID signature, and before the commit of the block to `Seen`, the block takes one of
//!    the [`MAX_GOSSIP_IMPORTS`] places here and a place in the import queue of the core. Without
//!    both it is IGNORE and `Seen` does not change, so a later copy can be ACCEPT.
//! 2. The turn of the core that adds the block to `Seen` starts the import. So no block is in `Seen`
//!    without an import, also if cl-p2p closes its stream before it has the verdict.
//! 3. A task of its own queues the import, waits for its end and logs it. A block that came before its
//!    slot is queued at the start of that slot.
//!
//! The stop of the service ends each task, and with it the import that it waits for.
//!
//! # An import without a verdict
//!
//! A later gossip copy of the block is IGNORE, whatever the import did. The time of an import for cl-verify
//! ends at the next slot start, so a block that comes just before one can be without a verdict on any host.
//! Such an import, and no other, has new tries ([`Served::try_again`]), after each of `RETRY_WAITS`:
//!
//! - The block gives its place here back first. At most `MAX_TRIED_BLOCKS` blocks have tries. When
//!   that bound is full, one more block has none.
//! - One try is in the core at a time. Each other import goes before it, and ends it if it waits for
//!   cl-verify.
//! - The tries end when the block is imported, final or too far behind the head.
//!
//! After them, and without them, the block comes back only from cl-sync or as the parent of another block.

use super::server::stopped;
use crate::core::{
    AcceptedBlock, CoreSender, Effect, Outcome, Served, SlotStart, Source, SubmitError,
};
use consensus_types::gloas::SignedBeaconBlock;
use state_transition::Preset;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, watch, Mutex, Semaphore};

/// The most blocks of gossip that wait for the end of their import \[est\]: half of the import queue
/// of node mode, so cl-sync always finds a place there. Each one has a signature of the proposer of
/// its slot.
pub const MAX_GOSSIP_IMPORTS: usize = 32;

/// The most accepted blocks that have new tries at once \[est\]. A chain has one at most, as gossip accepts
/// no child of a block that is not imported. The others are of other branches.
const MAX_TRIED_BLOCKS: usize = 4;

/// The wait before each new try \[est\]. The first one is short, because the block of the next slot needs
/// this one. None is zero: cl-verify can be overloaded.
const RETRY_WAITS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

/// The blocks that have new tries.
#[derive(Clone)]
struct Tries {
    places: Arc<Semaphore>,
    /// Of the one try that is in the core.
    lane: Arc<Mutex<()>>,
}

impl Tries {
    fn new() -> Self {
        Self {
            places: Arc::new(Semaphore::new(MAX_TRIED_BLOCKS)),
            lane: Arc::default(),
        }
    }

    /// Imports `block` again on `core` while `served`, the last answer, asks for it. Returns the last
    /// answer, or `None` if the core stopped.
    async fn run<E: Preset>(
        &self,
        core: &CoreSender<E>,
        block: &Arc<SignedBeaconBlock<E>>,
        source: &Source,
        mut served: Served,
    ) -> Option<Served> {
        if !served.try_again {
            return Some(served);
        }
        let Ok(_place) = self.places.try_acquire() else {
            return Some(served);
        };
        for wait in RETRY_WAITS {
            if !served.try_again {
                break;
            }
            tracing::info!(
                slot = block.message.slot,
                proposer = block.message.proposer_index,
                outcome = ?served.outcome,
                ?wait,
                "a block of gossip is tried again"
            );
            tokio::time::sleep(wait).await;
            let _lane = self.lane.lock().await;
            match core.import_again(Arc::clone(block), source.clone()) {
                Ok(answer) => served = answer.await.ok()?,
                Err(SubmitError::Stopped) => return None,
                // An overload uses up the try.
                Err(_) => {}
            }
        }
        Some(served)
    }
}

/// The places of the blocks that gossip accepts.
#[derive(Clone)]
pub(super) struct Imports {
    places: Arc<Semaphore>,
    tries: Tries,
    /// `None` without a service to stop.
    stop: Option<watch::Receiver<bool>>,
}

impl Imports {
    pub(super) fn new() -> Self {
        Self {
            places: Arc::new(Semaphore::new(MAX_GOSSIP_IMPORTS)),
            tries: Tries::new(),
            stop: None,
        }
    }

    /// The same places, whose tasks end when `stop` turns true or its sender is dropped.
    pub(super) fn stopping(mut self, stop: watch::Receiver<bool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Takes the places of `block` from `source`. The [`Effect`] starts its import on `core`, and gives
    /// the places back if it is dropped first. `Err` says why there is no place.
    pub(super) fn reserve<E: Preset>(
        &self,
        core: &CoreSender<E>,
        block: Arc<SignedBeaconBlock<E>>,
        source: Source,
    ) -> Result<Effect<E>, String> {
        let place = Arc::clone(&self.places).try_acquire_owned();
        let place = place
            .map_err(|_| format!("{MAX_GOSSIP_IMPORTS} blocks of gossip wait for their import"))?;
        let (slot, proposer) = (block.message.slot, block.message.proposer_index);
        let reserved = core.reserve_import(Arc::clone(&block), source.clone());
        let (import, answer) = reserved.map_err(|e| e.to_string())?;
        let (start, started) = oneshot::channel::<SlotStart>();
        let mut stop = self.stop.clone();
        let (core, tries) = (core.clone(), self.tries.clone());
        ipc::spawn_in_span(async move {
            // Else there was no ACCEPT, or the core finds the end of this task and logs it.
            let Some(Ok(start)) = before_stop(&mut stop, started).await else {
                return;
            };
            let imported = async {
                start.wait().await;
                import.send();
                let served = answer.await.ok()?;
                drop(place);
                tries.run(&core, &block, &source, served).await
            };
            let served = before_stop(&mut stop, imported).await.flatten();
            match served.map(|served| served.outcome) {
                None => tracing::info!(
                    slot,
                    proposer,
                    "the stop came before the end of the import of an accepted block of gossip"
                ),
                Some(Outcome::Committed { .. } | Outcome::AlreadyImported { .. }) => {
                    tracing::debug!(slot, proposer, "a block of gossip is imported");
                }
                Some(outcome) => {
                    tracing::warn!(
                        slot,
                        proposer,
                        ?outcome,
                        "a block of gossip is not imported"
                    );
                }
            }
        });
        Ok(Effect::Import(AcceptedBlock { slot, start }))
    }
}

/// The output of `work`, or `None` if `stop` comes first. Work that is ready wins.
pub(super) async fn before_stop<T>(
    stop: &mut Option<watch::Receiver<bool>>,
    work: impl Future<Output = T>,
) -> Option<T> {
    let Some(stop) = stop else {
        return Some(work.await);
    };
    tokio::select! {
        biased;
        done = work => Some(done),
        () = stopped(stop) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::queue;
    use crate::testing::{gloas_block, Spec};
    use tokio::time::Instant;

    const WAIT: Duration = Duration::from_secs(10);

    fn reserve(imports: &Imports, core: &CoreSender<Spec>) -> Result<Effect<Spec>, String> {
        let block = Arc::new(gloas_block(9, &[]).0);
        imports.reserve(core, block, Source::Sync)
    }

    /// Waits until each place is back.
    async fn all_back(imports: &Imports) {
        let all = u32::try_from(MAX_GOSSIP_IMPORTS).unwrap();
        let places = tokio::time::timeout(WAIT, imports.places.acquire_many(all)).await;
        drop(places.expect("a task kept its place").unwrap());
    }

    /// The blocks of gossip leave room in the queue for cl-sync. A block without an ACCEPT gives its
    /// places back.
    #[tokio::test]
    async fn the_blocks_of_gossip_are_bounded() {
        let (core, _items) = queue::<Spec>(MAX_GOSSIP_IMPORTS + 1);
        let imports = Imports::new();
        let held: Vec<_> = (0..MAX_GOSSIP_IMPORTS)
            .map(|_| reserve(&imports, &core).unwrap())
            .collect();
        let why = reserve(&imports, &core).err().expect("no place is left");
        assert!(why.contains("wait for their import"), "{why}");
        core.import(gloas_block(9, &[]).0).expect("cl-sync's place");
        drop(held);
        all_back(&imports).await;
        reserve(&imports, &core).unwrap();
    }

    /// Starts the import of a block at `slot`, which began.
    fn start(imports: &Imports, core: &CoreSender<Spec>, slot: u64) {
        let block = Arc::new(gloas_block(slot, &[]).0);
        let Ok(Effect::Import(block)) = imports.reserve(core, block, Source::Sync) else {
            panic!("a place for the block at {slot}");
        };
        assert!(block.start.send(SlotStart::new(0, Arc::new(|| 0))).is_ok());
    }

    /// A core that has the block at `good`, and no verdict on any other one, with the slot of each import.
    fn core_without_verdicts(good: u64) -> (CoreSender<Spec>, Arc<std::sync::Mutex<Vec<u64>>>) {
        let (core, items) = queue::<Spec>(2 * MAX_GOSSIP_IMPORTS);
        let slots = Arc::<std::sync::Mutex<Vec<u64>>>::default();
        let served = Arc::clone(&slots);
        tokio::spawn(items.serve_imports(move |slot| {
            served.lock().unwrap().push(slot);
            let block_root = Default::default();
            let ignored = Outcome::Ignored("no verdict".into());
            let is_good = slot == good;
            Served {
                turn: 1,
                outcome: if is_good {
                    Outcome::AlreadyImported { block_root }
                } else {
                    ignored
                },
                try_again: !is_good,
            }
        }));
        (core, slots)
    }

    /// While as many blocks as there are places have no verdict, a new block has a place and is imported.
    #[tokio::test(start_paused = true)]
    async fn blocks_without_a_verdict_keep_no_new_block_out() {
        let good = 100;
        let (core, slots) = core_without_verdicts(good);
        let imports = Imports::new();
        let begin = Instant::now();
        for slot in 1..=MAX_GOSSIP_IMPORTS as u64 {
            start(&imports, &core, slot);
        }
        all_back(&imports).await;
        start(&imports, &core, good);
        all_back(&imports).await;
        assert_eq!(slots.lock().unwrap().last(), Some(&good));
        assert_eq!(begin.elapsed(), Duration::ZERO, "before each new try");
        assert_eq!(imports.tries.places.available_permits(), 0);
        // The tries are bounded, and give their places back.
        let all = u32::try_from(MAX_TRIED_BLOCKS).unwrap();
        drop(imports.tries.places.acquire_many(all).await.unwrap());
        assert_eq!(begin.elapsed(), RETRY_WAITS.iter().sum::<Duration>());
        let tries = MAX_TRIED_BLOCKS * RETRY_WAITS.len();
        assert_eq!(slots.lock().unwrap().len(), MAX_GOSSIP_IMPORTS + 1 + tries);
    }

    /// An IGNORE for any other reason than a missing verdict is the end of a block.
    #[tokio::test(start_paused = true)]
    async fn another_ignore_has_no_new_try() {
        let (core, items) = queue::<Spec>(MAX_GOSSIP_IMPORTS);
        let count = Arc::new(std::sync::Mutex::new(0));
        let served = Arc::clone(&count);
        tokio::spawn(items.serve_imports(move |_| {
            *served.lock().unwrap() += 1;
            Served {
                turn: 1,
                outcome: Outcome::Ignored("the disk is full".into()),
                try_again: false,
            }
        }));
        let imports = Imports::new();
        start(&imports, &core, 1);
        all_back(&imports).await;
        tokio::time::sleep(RETRY_WAITS.iter().sum::<Duration>() * 2).await;
        assert_eq!(*count.lock().unwrap(), 1);
        assert_eq!(imports.tries.places.available_permits(), MAX_TRIED_BLOCKS);
    }

    /// A stop ends the wait for the next try, which holds a sender of the core.
    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_the_wait_for_the_next_try() {
        let (core, _slots) = core_without_verdicts(100);
        let (stop, stopped) = watch::channel(false);
        let imports = Imports::new().stopping(stopped);
        let begin = Instant::now();
        start(&imports, &core, 1);
        // In the wait before the second try.
        let then = RETRY_WAITS[0] + RETRY_WAITS[1] / 2;
        tokio::time::sleep(then).await;
        stop.send_replace(true);
        let all = u32::try_from(MAX_TRIED_BLOCKS).unwrap();
        drop(imports.tries.places.acquire_many(all).await.unwrap());
        assert_eq!(begin.elapsed(), then);
    }

    /// A stop ends the tasks, also one whose import waits for its slot or for its end: each holds a
    /// sender of the core or a place.
    #[tokio::test]
    async fn a_stop_ends_each_wait() {
        let (core, _items) = queue::<Spec>(MAX_GOSSIP_IMPORTS);
        let (stop, stopped) = watch::channel(false);
        let imports = Imports::new().stopping(stopped);
        let mut waits = Vec::new();
        for start_ms in [u128::MAX, 0] {
            let Ok(Effect::Import(block)) = reserve(&imports, &core) else {
                panic!("the effect of a block is its import");
            };
            let start = SlotStart::new(start_ms, Arc::new(|| 0));
            assert!(block.start.send(start).is_ok());
            waits.push(reserve(&imports, &core).unwrap());
        }
        stop.send_replace(true);
        all_back(&imports).await;
    }
}

//! The justified checkpoint whose state the core could not make ([`Waiting`]).
//!
//! The state of a checkpoint whose block is before its epoch is the post-state of that block after
//! `process_slots` to the first slot of the epoch. Each epoch start of those slots reads the verdict
//! of each pending deposit of a new key that it takes ([`deposits`](crate::verify::deposits)). The
//! core has the verdicts that an import of this process asked for: the import of a block after the
//! epoch start asked for the same ones. A restart loses them, and an epoch start with no block after
//! it has none yet.
//!
//! When `process_slots` fails for the justified state because a verdict is missing, and only then,
//! the core lists the deposit sets of the checkpoint (`pending_deposit_signature_sets`, one pass over
//! the registry, one time for a checkpoint). It takes the verdicts that an import stored from the
//! disk, and asks cl-verify for the others, in a call that the core thread does not wait for (see
//! [Checkpoint states](super::actor#checkpoint-states)). This is what the core keeps meanwhile: the
//! list, the call, and when the next try is due.
//!
//! Nothing here is kept for a restart. A start makes the state of the justified checkpoint from the
//! verdicts on disk (`persist::fc_restore`).

use crate::verify::deposits::{DepositVerdicts, Judged};
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::Slot;
use state_transition::SignatureSet;
use tokio::sync::oneshot;
use tokio::task::AbortHandle;

/// A call for deposit verdicts that is out. It ends with its drop, so a core that stops, or a
/// checkpoint that is not the justified one any more, does not wait for it.
pub(super) struct VerdictCall {
    /// `Err` if the call ended with no answer: it failed, or it was ended.
    answer: oneshot::Receiver<Judged>,
    task: AbortHandle,
}

impl VerdictCall {
    /// `task` sends its answer to `answer`, and drops the sender if it has none.
    pub(super) fn new(answer: oneshot::Receiver<Judged>, task: AbortHandle) -> Self {
        Self { answer, task }
    }
}

impl Drop for VerdictCall {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The justified checkpoint without a state, if the core tried to make it.
#[derive(Default)]
pub(super) struct Waiting(Option<Held>);

struct Held {
    checkpoint: Checkpoint,
    why: Why,
}

/// Why `process_slots` failed for the state.
enum Why {
    /// It read a deposit verdict that the core does not have.
    Verdicts {
        /// Each set that the slots from the block of the checkpoint to its epoch can read, with or
        /// without a verdict.
        sets: Vec<SignatureSet>,
        call: Option<VerdictCall>,
        /// The slot of the wall clock in which a call left a set without a verdict. The next call
        /// comes in a later slot: cl-verify can be away or overloaded.
        no_verdict: Option<Slot>,
    },
    /// Another reason, in this slot of the wall clock. The next try comes in a later slot.
    Other(Slot),
}

/// `true` if the wall clock is in a later slot than `slot`.
fn is_after(now: Option<Slot>, slot: Slot) -> bool {
    now.is_some_and(|now| now > slot)
}

fn lacks(sets: &[SignatureSet], deposits: &DepositVerdicts) -> bool {
    sets.iter().any(|set| !deposits.has(set))
}

impl Waiting {
    fn why(&self, checkpoint: &Checkpoint) -> Option<&Why> {
        let held = self.0.as_ref().filter(|h| h.checkpoint == *checkpoint);
        held.map(|h| &h.why)
    }

    /// `true` if no try to make the state of `checkpoint` is due in the slot `now` of the wall clock:
    /// `process_slots` failed for it, and the core still lacks a verdict of its list, or the other
    /// failure was in this slot.
    pub(super) fn holds(
        &self,
        checkpoint: &Checkpoint,
        deposits: &DepositVerdicts,
        now: Option<Slot>,
    ) -> bool {
        match self.why(checkpoint) {
            Some(Why::Verdicts { sets, .. }) => lacks(sets, deposits),
            Some(Why::Other(slot)) => !is_after(now, *slot),
            None => false,
        }
    }

    /// `true` if the state of `checkpoint` waits for a deposit verdict.
    pub(super) fn lacks_verdict(
        &self,
        checkpoint: &Checkpoint,
        deposits: &DepositVerdicts,
    ) -> bool {
        matches!(self.why(checkpoint), Some(Why::Verdicts { sets, .. }) if lacks(sets, deposits))
    }

    /// The list of `checkpoint`, if it has one: the core lists a checkpoint one time.
    pub(super) fn sets(&self, checkpoint: &Checkpoint) -> Option<Vec<SignatureSet>> {
        match self.why(checkpoint) {
            Some(Why::Verdicts { sets, .. }) => Some(sets.clone()),
            _ => None,
        }
    }

    /// The state of `checkpoint` waits for the verdicts of `sets`. A call that is out for it stays.
    pub(super) fn wait(&mut self, checkpoint: Checkpoint, sets: Vec<SignatureSet>) {
        if matches!(self.why(&checkpoint), Some(Why::Verdicts { .. })) {
            return;
        }
        let why = Why::Verdicts {
            sets,
            call: None,
            no_verdict: None,
        };
        self.0 = Some(Held { checkpoint, why });
    }

    /// The state of `checkpoint` failed for another reason in the slot `now` of the wall clock.
    pub(super) fn refuse(&mut self, checkpoint: Checkpoint, now: Option<Slot>) {
        let why = Why::Other(now.unwrap_or(0));
        self.0 = Some(Held { checkpoint, why });
    }

    /// The justified checkpoint has its state, or it is another one. Ends the call.
    pub(super) fn clear(&mut self) {
        self.0 = None;
    }

    /// The sets of the call that is due in the slot `now` of the wall clock: a verdict is missing, no
    /// call is out, and no call of this slot left a set without a verdict.
    pub(super) fn to_ask(
        &self,
        deposits: &DepositVerdicts,
        now: Option<Slot>,
    ) -> Option<Vec<SignatureSet>> {
        let Some(Why::Verdicts {
            sets,
            call: None,
            no_verdict,
        }) = self.0.as_ref().map(|h| &h.why)
        else {
            return None;
        };
        let due = no_verdict.is_none_or(|slot| is_after(now, slot)) && lacks(sets, deposits);
        due.then(|| sets.clone())
    }

    fn verdicts(
        &mut self,
    ) -> Option<(&[SignatureSet], &mut Option<VerdictCall>, &mut Option<Slot>)> {
        match self.0.as_mut().map(|h| &mut h.why) {
            Some(Why::Verdicts {
                sets,
                call,
                no_verdict,
            }) => Some((sets, call, no_verdict)),
            _ => None,
        }
    }

    /// `call` is out.
    pub(super) fn asked(&mut self, call: VerdictCall) {
        if let Some((_, out, _)) = self.verdicts() {
            *out = Some(call);
        }
    }

    /// The answer of the call that is out.
    pub(super) fn answer(&mut self) -> Option<&mut oneshot::Receiver<Judged>> {
        let (_, call, _) = self.verdicts()?;
        call.as_mut().map(|call| &mut call.answer)
    }

    /// A call ended, or none started, in the slot `now` of the wall clock. `false` if `deposits`
    /// still lacks a verdict: then no call starts in this slot any more.
    pub(super) fn landed(&mut self, deposits: &DepositVerdicts, now: Option<Slot>) -> bool {
        let Some((sets, call, no_verdict)) = self.verdicts() else {
            return true;
        };
        *call = None;
        let lacks = lacks(sets, deposits);
        *no_verdict = lacks.then_some(now.unwrap_or(0));
        !lacks
    }

    /// Ends the call that is out, for a core that stops.
    pub(super) fn end_call(&mut self) {
        if let Some((_, call, _)) = self.verdicts() {
            *call = None;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use consensus_types::primitives::Root;
    use state_transition::SignerRef;
    use std::future::pending;

    fn set(n: u8) -> SignatureSet {
        SignatureSet::single(SignerRef::Inline([n; 48]), Root::repeat_byte(n), [n; 96])
    }

    fn checkpoint(epoch: u64) -> Checkpoint {
        Checkpoint {
            epoch,
            root: Root::ZERO,
        }
    }

    fn judged(sets: &[SignatureSet]) -> DepositVerdicts {
        let mut deposits = DepositVerdicts::new(8);
        deposits.judge_for_test(sets.to_vec(), |_| true);
        deposits
    }

    /// A call whose task never answers, and that task.
    fn call() -> (VerdictCall, tokio::task::JoinHandle<()>) {
        let (tx, answer) = oneshot::channel::<Judged>();
        let task = tokio::spawn(async move {
            let _tx = tx;
            pending::<()>().await;
        });
        (VerdictCall::new(answer, task.abort_handle()), task)
    }

    /// The state waits while one of its sets has no verdict, and the call names each set. One call
    /// at a time. A call that leaves a set without a verdict holds the next one until a later slot.
    #[tokio::test]
    async fn a_state_waits_for_each_verdict_of_its_list() {
        let mut waiting = Waiting::default();
        let none = judged(&[]);
        assert!(!waiting.holds(&checkpoint(1), &none, Some(7)), "not tried");
        assert!(waiting.to_ask(&none, Some(7)).is_none());

        waiting.wait(checkpoint(1), vec![set(1), set(2)]);
        let one = judged(&[set(1)]);
        assert!(waiting.holds(&checkpoint(1), &one, Some(7)));
        assert!(waiting.lacks_verdict(&checkpoint(1), &one));
        assert!(!waiting.holds(&checkpoint(2), &one, Some(7)), "another one");
        assert_eq!(waiting.sets(&checkpoint(1)).unwrap(), [set(1), set(2)]);
        assert_eq!(waiting.to_ask(&one, Some(7)).unwrap(), [set(1), set(2)]);

        waiting.asked(call().0);
        assert!(waiting.answer().is_some());
        assert!(waiting.to_ask(&one, Some(7)).is_none(), "one call");
        waiting.wait(checkpoint(1), vec![set(9)]);
        assert!(waiting.answer().is_some(), "the call stays");

        assert!(!waiting.landed(&one, Some(7)));
        assert!(waiting.answer().is_none());
        assert!(waiting.to_ask(&one, Some(7)).is_none(), "the same slot");
        assert!(waiting.to_ask(&one, None).is_none(), "before genesis");
        assert!(waiting.to_ask(&one, Some(8)).is_some());

        let both = judged(&[set(1), set(2)]);
        assert!(waiting.landed(&both, Some(8)));
        assert!(
            !waiting.holds(&checkpoint(1), &both, Some(8)),
            "a try is due"
        );
        assert!(waiting.to_ask(&both, Some(9)).is_none());
    }

    /// A failure for another reason is tried again in a later slot of the wall clock, not before.
    #[test]
    fn another_failure_is_tried_again_in_a_later_slot() {
        let mut waiting = Waiting::default();
        let none = judged(&[]);
        waiting.refuse(checkpoint(1), Some(7));
        assert!(waiting.holds(&checkpoint(1), &none, Some(7)));
        assert!(waiting.holds(&checkpoint(1), &none, None));
        assert!(!waiting.holds(&checkpoint(1), &none, Some(8)));
        assert!(!waiting.lacks_verdict(&checkpoint(1), &none));
        assert!(waiting.sets(&checkpoint(1)).is_none());
        assert!(waiting.to_ask(&none, Some(8)).is_none());
        assert!(waiting.landed(&none, Some(8)), "no call was out");
    }

    /// The call ends when the core stops, when the state is there, and when another failure takes
    /// the place of the wait.
    #[tokio::test]
    async fn a_call_ends_with_its_drop() {
        for end in 0..3 {
            let mut waiting = Waiting::default();
            waiting.wait(checkpoint(1), vec![set(1)]);
            let (call, task) = call();
            waiting.asked(call);
            match end {
                0 => waiting.end_call(),
                1 => waiting.clear(),
                _ => waiting.refuse(checkpoint(2), Some(7)),
            }
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(waiting.answer().is_none());
        }
    }
}

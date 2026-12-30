//! The scan of a live window for the events whose rules changed late in Gloas.
//!
//! A mismatch at one of these events can come from the rules the network ran, not from our
//! transition:
//!
//! - consensus-specs PR 5719: `slash_validator` empties the pending builder payments of the
//!   blocks that the slashed validator proposed. The scan flags a proposer slashing, and an
//!   attester slashing (it calls `slash_validator` too), of a validator with such a payment.
//! - consensus-specs PR 5695: the payment of the parent settles before the exit requests of its
//!   payload, so the exit of a builder with a pending payment is ignored. The scan flags an exit
//!   request of such a builder.
//!
//! The scan follows the payments from the anchor state through the bids of the window, without
//! a state transition. A payment is pending until a FULL child settles it, or until the end of
//! the epoch after its slot. The scan does not follow the builder registry: an exit of a key
//! that is not in the anchor's registry, or that has a deposit in the window, is flagged when
//! any payment is pending. So a flag can be a false alarm, and a clean scan has no such event.

use consensus_types::gloas::{AttesterSlashing, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{
    BLSPubkey, BuilderIndex, Epoch, Gwei, Root, Slot, ValidatorIndex,
};
use consensus_types::EthSpec;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

/// What the scan of a replay window found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prescan {
    /// The flagged events, in slot order.
    pub flags: Vec<PrescanFlag>,
}

/// One event that overlaps a pending builder payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrescanFlag {
    /// The slot of the block that holds the slashing or the exit request.
    pub slot: Slot,
    /// The event and the payments.
    pub detail: String,
}

impl Prescan {
    /// No event was found.
    pub fn is_clean(&self) -> bool {
        self.flags.is_empty()
    }
}

impl fmt::Display for Prescan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_clean() {
            return writeln!(f, "prescan: clean");
        }
        writeln!(f, "prescan: flagged {}", self.flags.len())?;
        for flag in &self.flags {
            writeln!(f, "prescan_flag: slot {}: {}", flag.slot, flag.detail)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Payment {
    proposer: ValidatorIndex,
    builder: BuilderIndex,
    amount: Gwei,
}

/// Follows the pending payments through the blocks of a window, in slot order.
pub(super) struct Scanner {
    slots_per_epoch: u64,
    /// The pending payments by the slot of their bid.
    payments: BTreeMap<Slot, Payment>,
    /// The builder registry of the anchor.
    builders: HashMap<BLSPubkey, BuilderIndex>,
    /// The builder keys with a deposit request in the window.
    deposited: HashSet<BLSPubkey>,
    parent_slot: Slot,
    parent_hash: Root,
    parent_payment: Option<Payment>,
    found: Prescan,
}

impl Scanner {
    /// Starts at `state`, the post-state of the anchor block.
    pub(super) fn new<E: EthSpec>(state: &BeaconState<E>) -> Self {
        let slots_per_epoch = E::slots_per_epoch();
        let epoch_start = state.slot - state.slot % slots_per_epoch;
        // The first half of the vector is the previous epoch, the second half the current one.
        let payments: BTreeMap<Slot, Payment> = (0u64..)
            .zip(state.builder_pending_payments.iter())
            .filter(|(_, payment)| payment.withdrawal.amount > 0)
            .map(|(index, payment)| {
                let pending = Payment {
                    proposer: payment.proposer_index,
                    builder: payment.withdrawal.builder_index,
                    amount: payment.withdrawal.amount,
                };
                (
                    (epoch_start + index).saturating_sub(slots_per_epoch),
                    pending,
                )
            })
            .collect();
        let mut builders = HashMap::new();
        for (index, builder) in (0u64..).zip(state.builders.iter()) {
            builders.entry(builder.pubkey).or_insert(index);
        }
        let bid = &state.latest_execution_payload_bid;
        Self {
            slots_per_epoch,
            payments,
            builders,
            deposited: HashSet::new(),
            parent_slot: state.latest_block_header.slot,
            parent_hash: bid.block_hash,
            parent_payment: (bid.value > 0).then_some(Payment {
                proposer: state.latest_block_header.proposer_index,
                builder: bid.builder_index,
                amount: bid.value,
            }),
            found: Prescan::default(),
        }
    }

    /// Scans the next block, in the order in which `process_block` reads it.
    pub(super) fn block<E: EthSpec>(&mut self, block: &SignedBeaconBlock<E>) {
        let message = &block.message;
        let body = &message.body;
        let bid = &body.signed_execution_payload_bid.message;
        let epoch = self.epoch(message.slot);
        let spe = self.slots_per_epoch;
        self.payments.retain(|paid, _| paid / spe + 1 >= epoch);

        // Only a FULL parent has requests, and its payment is pending until this block.
        let requests = &body.parent_execution_requests;
        let full = bid.parent_block_hash == self.parent_hash;
        if let Some(payment) = self.parent_payment.filter(|_| full) {
            self.payments.insert(self.parent_slot, payment);
        }
        self.deposited
            .extend(requests.builder_deposits.iter().map(|d| d.pubkey));
        for exit in requests.builder_exits.iter() {
            let known = self
                .builders
                .get(&exit.pubkey)
                .filter(|_| !self.deposited.contains(&exit.pubkey))
                .copied();
            let who = match known {
                Some(index) => format!("exit request of builder {index}"),
                None => format!(
                    "exit request of builder key 0x{}, not resolved to an index",
                    hex::encode(exit.pubkey)
                ),
            };
            self.flag(message.slot, &who, |p| known.is_none_or(|b| p.builder == b));
        }
        if full {
            self.payments.remove(&self.parent_slot);
        }

        self.parent_slot = message.slot;
        self.parent_hash = bid.block_hash;
        self.parent_payment = (bid.value > 0).then_some(Payment {
            proposer: message.proposer_index,
            builder: bid.builder_index,
            amount: bid.value,
        });
        if let Some(payment) = self.parent_payment {
            self.payments.insert(message.slot, payment);
        }

        for slashing in body.proposer_slashings.iter() {
            let slashed = slashing.signed_header_1.message.proposer_index;
            self.slash(message.slot, "proposer", slashed);
        }
        for slashing in body.attester_slashings.iter() {
            for slashed in slashed_attesters(slashing) {
                self.slash(message.slot, "attester", slashed);
            }
        }
    }

    pub(super) fn finish(self) -> Prescan {
        self.found
    }

    fn epoch(&self, slot: Slot) -> Epoch {
        slot / self.slots_per_epoch
    }

    fn slash(&mut self, slot: Slot, kind: &str, slashed: ValidatorIndex) {
        let who = format!("{kind} slashing of validator {slashed}");
        self.flag(slot, &who, |p| p.proposer == slashed);
        self.payments.retain(|_, p| p.proposer != slashed);
    }

    /// Flags `who` when a pending payment matches.
    fn flag(&mut self, slot: Slot, who: &str, matches: impl Fn(&Payment) -> bool) {
        let hit: Vec<String> = self
            .payments
            .iter()
            .filter(|(_, payment)| matches(payment))
            .map(|(paid, p)| {
                format!(
                    "slot {paid} (proposer {}, builder {}, {} Gwei)",
                    p.proposer, p.builder, p.amount
                )
            })
            .collect();
        if !hit.is_empty() {
            self.found.flags.push(PrescanFlag {
                slot,
                detail: format!("{who} overlaps the pending payment of {}", hit.join(", ")),
            });
        }
    }
}

/// The validators that both attestations name.
fn slashed_attesters<E: EthSpec>(slashing: &AttesterSlashing<E>) -> BTreeSet<ValidatorIndex> {
    let first: BTreeSet<_> = slashing.attestation_1.attesting_indices.iter().collect();
    slashing
        .attestation_2
        .attesting_indices
        .iter()
        .filter(|index| first.contains(index))
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::common::{
        AttestationData, BeaconBlockHeader, Checkpoint, ProposerSlashing, SignedBeaconBlockHeader,
    };
    use consensus_types::gloas::IndexedAttestation;
    use consensus_types::Minimal;
    use state_transition::testing::{
        builder, builder_deposit_request, builder_exit_request, genesis_state, signed_block,
    };

    type Block = SignedBeaconBlock<Minimal>;

    /// The keys of builders 0 and 1.
    const KEYS: [u8; 2] = [0xa1, 0xa2];
    /// The proposer and the slot of the payment that is pending at the anchor, to builder 0.
    const PROPOSER: ValidatorIndex = 7;
    const PAID: Slot = 10;

    /// An anchor at slot 12 (epoch 1) with one pending payment. Its own bid has no value.
    fn anchor() -> BeaconState<Minimal> {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 8]);
        for key in KEYS {
            state.builders.push(builder(key, 1 << 40, 0)).unwrap();
        }
        state.slot = 12;
        state.latest_block_header.slot = 12;
        state.latest_execution_payload_bid.block_hash = hash(12);
        let index = 8 + PAID % 8;
        let payment = state
            .builder_pending_payments
            .get_mut(index as usize)
            .unwrap();
        payment.proposer_index = PROPOSER;
        payment.withdrawal.amount = 5;
        state
    }

    fn hash(slot: Slot) -> Root {
        Root::repeat_byte(slot as u8)
    }

    /// A block of proposer 1 on an EMPTY parent, with a bid of builder 1.
    fn block(slot: Slot, value: Gwei) -> Block {
        let mut block = signed_block::<Minimal>(slot, 1);
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = Root::repeat_byte(0xee);
        bid.block_hash = hash(slot);
        bid.builder_index = 1;
        bid.value = value;
        block
    }

    /// `block` on the FULL block of `parent`.
    fn full(mut block: Block, parent: Slot) -> Block {
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = hash(parent);
        block
    }

    fn slashing_proposer(mut block: Block, proposer_index: ValidatorIndex) -> Block {
        let header = SignedBeaconBlockHeader {
            message: BeaconBlockHeader {
                slot: 0,
                proposer_index,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body_root: Root::ZERO,
            },
            signature: [0; 96],
        };
        let slashing = ProposerSlashing {
            signed_header_1: header.clone(),
            signed_header_2: header,
        };
        block.message.body.proposer_slashings = vec![slashing].try_into().unwrap();
        block
    }

    fn slashing_attesters(mut block: Block, one: &[u64], two: &[u64]) -> Block {
        let checkpoint = Checkpoint {
            epoch: 0,
            root: Root::ZERO,
        };
        let attestation = |indices: &[u64]| IndexedAttestation::<Minimal> {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data: AttestationData {
                slot: 0,
                index: 0,
                beacon_block_root: Root::ZERO,
                source: checkpoint.clone(),
                target: checkpoint.clone(),
            },
            signature: [0; 96],
        };
        let slashing = AttesterSlashing {
            attestation_1: attestation(one),
            attestation_2: attestation(two),
        };
        block.message.body.attester_slashings = vec![slashing].try_into().unwrap();
        block
    }

    fn exiting(mut block: Block, key: u8) -> Block {
        let requests = &mut block.message.body.parent_execution_requests;
        requests.builder_exits = vec![builder_exit_request(key)].try_into().unwrap();
        block
    }

    /// The flagged slots and details of a scan from [`anchor`].
    fn scan(blocks: &[Block]) -> Vec<(Slot, String)> {
        let mut scanner = Scanner::new(&anchor());
        for block in blocks {
            scanner.block(block);
        }
        let flags = scanner.finish().flags;
        flags.into_iter().map(|f| (f.slot, f.detail)).collect()
    }

    #[test]
    fn a_window_without_events_is_clean() {
        assert_eq!(scan(&[block(13, 3), full(block(14, 4), 13)]), []);
        assert_eq!(Prescan::default().to_string(), "prescan: clean\n");
    }

    #[test]
    fn a_slashing_of_a_proposer_with_a_pending_payment_is_flagged() {
        let flags = scan(&[slashing_proposer(block(13, 0), PROPOSER)]);
        let detail = "proposer slashing of validator 7 overlaps the pending payment of slot 10 \
                      (proposer 7, builder 0, 5 Gwei)";
        assert_eq!(flags, [(13, detail.to_owned())]);
        // Another validator, and a second slashing after the first one emptied the payment.
        assert_eq!(scan(&[slashing_proposer(block(13, 0), 6)]), []);
        let twice = [13, 14].map(|slot| slashing_proposer(block(slot, 0), PROPOSER));
        assert_eq!(scan(&twice).len(), 1);
        // A payment of a block in the window, slashed on an EMPTY child.
        let flags = scan(&[block(13, 3), slashing_proposer(block(14, 0), 1)]);
        assert_eq!(flags.len(), 1);
        assert!(flags[0]
            .1
            .contains("slot 13 (proposer 1, builder 1, 3 Gwei)"));
    }

    #[test]
    fn an_attester_slashing_is_flagged_for_the_common_validators() {
        let flags = scan(&[slashing_attesters(
            block(13, 0),
            &[2, PROPOSER],
            &[PROPOSER],
        )]);
        assert_eq!(flags.len(), 1);
        assert!(flags[0].1.starts_with("attester slashing of validator 7 "));
        assert_eq!(
            scan(&[slashing_attesters(block(13, 0), &[2, PROPOSER], &[2])]),
            []
        );
    }

    #[test]
    fn a_settled_or_expired_payment_is_not_pending() {
        // The FULL child settles the payment of slot 13 before its slashings run.
        let child = slashing_proposer(full(block(14, 0), 13), 1);
        assert_eq!(scan(&[block(13, 3), child]), []);
        // The payment of slot 10 (epoch 1) is pending to the end of epoch 2.
        let late = |slot| scan(&[slashing_proposer(block(slot, 0), PROPOSER)]).len();
        assert_eq!((late(23), late(24)), (1, 0));
    }

    #[test]
    fn an_exit_of_a_builder_with_a_pending_payment_is_flagged() {
        let on_full_parent = |value, key| {
            let child = exiting(full(block(14, 0), 13), key);
            scan(&[block(13, value), child])
        };
        // The payment of the parent itself counts: it settles in the block of the exit.
        let flags = on_full_parent(3, KEYS[1]);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].0, 14);
        assert!(flags[0].1.starts_with("exit request of builder 1 overlaps"));
        assert_eq!(on_full_parent(0, KEYS[1]), []);
        // Builder 0 has the payment of the anchor state.
        assert_eq!(on_full_parent(0, KEYS[0]).len(), 1);
    }

    /// The payment of a parent older than the previous epoch has no entry in the state.
    #[test]
    fn an_exit_on_an_old_full_parent_is_flagged() {
        let child = exiting(full(block(40, 0), 13), KEYS[1]);
        assert_eq!(scan(&[block(13, 3), child]).len(), 1);
    }

    #[test]
    fn an_exit_of_an_unresolved_builder_is_flagged_with_any_payment() {
        let flags = scan(&[exiting(full(block(13, 0), 12), 0xcc)]);
        assert_eq!(flags.len(), 1);
        assert!(flags[0].1.contains("not resolved to an index"));
        // A deposit in the window can put builder 1 at another index.
        let mut deposit = full(block(13, 0), 12);
        let requests = &mut deposit.message.body.parent_execution_requests;
        requests.builder_deposits = vec![builder_deposit_request(KEYS[1], 1)]
            .try_into()
            .unwrap();
        let exit = exiting(full(block(14, 0), 13), KEYS[1]);
        assert_eq!(scan(&[deposit, exit.clone()]).len(), 1);
        assert_eq!(scan(&[full(block(13, 0), 12), exit]), []);
    }
}

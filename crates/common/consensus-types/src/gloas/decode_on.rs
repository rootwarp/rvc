//! The decode of a [`BeaconState`] next to a state that is already in memory.

use super::BeaconState;
use crate::preset::EthSpec;
use milhouse::{ProgressiveList, UpdateMap, Value};
use ssz::{Decode, DecodeError, SszDecoderBuilder};

/// Decodes the fields of a [`BeaconState`] in the order of the container: `patch` as
/// [`patched`] on the list of `$base`, `plain` by itself.
macro_rules! decode_fields {
    ($bytes:ident, $base:ident, { $( $field:ident: $how:ident ),* $(,)? }) => {{
        let mut builder = SszDecoderBuilder::new($bytes);
        $( register(&mut builder, &$base.$field)?; )*
        let mut parts = builder.build()?;
        BeaconState {
            $( $field: parts.decode_next_with(|bytes| $how(bytes, &$base.$field))?, )*
        }
    }};
}

impl<E: EthSpec> BeaconState<E> {
    /// [`Decode::from_ssz_bytes`] of a state that shares its equal subtrees with `base`.
    ///
    /// The result is the same state. The lists with an entry for each validator are most of a state, and
    /// they get no second tree on the way: `base` lends its tree, and only the entries that differ are
    /// written. A list that is shorter than the one of `base` decodes whole first.
    ///
    /// Call [`Self::apply_updates`] on `base` first, and hash it: the result keeps the hashes of what it
    /// shares.
    ///
    /// # Errors
    ///
    /// `bytes` are not the SSZ of a state.
    pub fn from_ssz_bytes_on(bytes: &[u8], base: &Self) -> Result<Self, DecodeError> {
        let mut state = decode_fields!(bytes, base, {
            genesis_time: plain,
            genesis_validators_root: plain,
            slot: plain,
            fork: plain,
            latest_block_header: plain,
            block_roots: plain,
            state_roots: plain,
            historical_roots: plain,
            eth1_data: plain,
            eth1_data_votes: plain,
            eth1_deposit_index: plain,
            validators: patched,
            balances: patched,
            randao_mixes: plain,
            slashings: plain,
            previous_epoch_participation: patched,
            current_epoch_participation: patched,
            justification_bits: plain,
            previous_justified_checkpoint: plain,
            current_justified_checkpoint: plain,
            finalized_checkpoint: plain,
            inactivity_scores: patched,
            current_sync_committee: plain,
            next_sync_committee: plain,
            latest_block_hash: plain,
            next_withdrawal_index: plain,
            next_withdrawal_validator_index: plain,
            historical_summaries: plain,
            deposit_requests_start_index: plain,
            deposit_balance_to_consume: plain,
            exit_balance_to_consume: plain,
            earliest_exit_epoch: plain,
            consolidation_balance_to_consume: plain,
            earliest_consolidation_epoch: plain,
            pending_deposits: plain,
            pending_partial_withdrawals: plain,
            pending_consolidations: plain,
            proposer_lookahead: plain,
            builders: plain,
            next_withdrawal_builder_index: plain,
            execution_payload_availability: plain,
            builder_pending_payments: plain,
            builder_pending_withdrawals: plain,
            latest_execution_payload_bid: plain,
            payload_expected_withdrawals: plain,
            ptc_window: plain,
        });
        // The other trees, which are small. A failed rebase only shares less memory.
        let _ = state.rebase_on(base);
        Ok(state)
    }
}

/// The next item of `builder` has the type of `_like`.
fn register<T: Decode>(builder: &mut SszDecoderBuilder<'_>, _like: &T) -> Result<(), DecodeError> {
    builder.register_type::<T>()
}

fn plain<T: Decode>(bytes: &[u8], _like: &T) -> Result<T, DecodeError> {
    T::from_ssz_bytes(bytes)
}

/// The list in `bytes`: `base` with the entries that differ, and with the ones after its end.
fn patched<T: Value, U: UpdateMap<T>>(
    bytes: &[u8],
    base: &ProgressiveList<T, U>,
) -> Result<ProgressiveList<T, U>, DecodeError> {
    let each = <T as Decode>::ssz_fixed_len();
    if !<T as Decode>::is_ssz_fixed_len() || each == 0 || bytes.len() / each < base.len() {
        return ProgressiveList::from_ssz_bytes(bytes);
    }
    let invalid = |err| DecodeError::BytesInvalid(format!("a list on its base: {err:?}"));
    let mut list = base.clone();
    let mut held = base.iter();
    for (index, bytes) in bytes.chunks(each).enumerate() {
        let value = T::from_ssz_bytes(bytes)?;
        match held.next() {
            Some(old) if *old == value => {}
            Some(_) => {
                if let Some(old) = list.get_mut(index) {
                    *old = value;
                }
            }
            None => list.push(value).map_err(invalid)?,
        }
    }
    list.apply_updates().map_err(invalid)?;
    Ok(list)
}

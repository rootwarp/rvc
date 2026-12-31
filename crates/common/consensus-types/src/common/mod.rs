//! Containers with the same shape in Fulu and Gloas.
//!
//! Transcribed from consensus-specs v1.7.0-beta.4 `specs/{phase0,altair,capella,electra}`, plus
//! the data-column types Gloas leaves unchanged (`fulu/das-core.md`, `fulu/p2p-interface.md`);
//! the fork modules re-export them next to their fork-specific containers.

use crate::macros::container;
use crate::preset::{DepositProofLength, EthSpec};
use crate::primitives::*;
use ethereum_hashing::hash_fixed;
use ssz::BitVector;
use ssz_types::{FixedVector, VariableList};
use tree_hash::{Hash256, PackedEncoding, TreeHash, TreeHashType};

/// `Cell` (`fulu/das-core.md`): `ByteVector[BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_CELL]`.
pub type Cell<E> = FixedVector<u8, <E as EthSpec>::BytesPerCell>;
/// `DataColumnIndices` (`fulu/p2p-interface.md`): `List[ColumnIndex, NUMBER_OF_COLUMNS]`.
pub type DataColumnIndices<E> = VariableList<ColumnIndex, <E as EthSpec>::NumberOfColumns>;

container! {
    #[default]
    /// `Checkpoint`.
    Checkpoint { epoch: Epoch, root: Root }
}

container! {
    #[default]
    /// `Fork`.
    Fork { previous_version: Version, current_version: Version, epoch: Epoch }
}

container! {
    /// `ForkData`: hashed into every signing domain.
    ForkData { current_version: Version, genesis_validators_root: Root }
}

container! {
    /// `SigningData`: the message a BLS signature commits to.
    SigningData { object_root: Root, domain: Domain }
}

container! {
    /// `AttestationData`.
    AttestationData {
        slot: Slot,
        index: CommitteeIndex,
        beacon_block_root: Root,
        source: Checkpoint,
        target: Checkpoint,
    }
}

container! {
    /// `SingleAttestation` (Electra).
    SingleAttestation {
        committee_index: CommitteeIndex,
        attester_index: ValidatorIndex,
        data: AttestationData,
        signature: BLSSignature,
    }
}

container! {
    #[default]
    /// `BeaconBlockHeader`.
    BeaconBlockHeader {
        slot: Slot,
        proposer_index: ValidatorIndex,
        parent_root: Root,
        state_root: Root,
        body_root: Root,
    }
}

container! {
    /// `SignedBeaconBlockHeader`.
    SignedBeaconBlockHeader { message: BeaconBlockHeader, signature: BLSSignature }
}

container! {
    /// `ProposerSlashing`.
    ProposerSlashing {
        signed_header_1: SignedBeaconBlockHeader,
        signed_header_2: SignedBeaconBlockHeader,
    }
}

container! {
    #[default]
    /// `Eth1Data`.
    Eth1Data { deposit_root: Root, deposit_count: u64, block_hash: Hash32 }
}

container! {
    /// `Eth1Block` (validator guide).
    Eth1Block { timestamp: u64, deposit_root: Root, deposit_count: u64 }
}

container! {
    /// `PowBlock` (Bellatrix fork choice).
    PowBlock { block_hash: Hash32, parent_hash: Hash32, total_difficulty: U256 }
}

container! {
    /// `DepositMessage`.
    DepositMessage { pubkey: BLSPubkey, withdrawal_credentials: Bytes32, amount: Gwei }
}

container! {
    /// `DepositData`.
    DepositData {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        signature: BLSSignature,
    }
}

container! {
    /// `Deposit`.
    Deposit { proof: FixedVector<Bytes32, DepositProofLength>, data: DepositData }
}

container! {
    /// `VoluntaryExit`.
    VoluntaryExit { epoch: Epoch, validator_index: ValidatorIndex }
}

container! {
    /// `SignedVoluntaryExit`.
    SignedVoluntaryExit { message: VoluntaryExit, signature: BLSSignature }
}

container! {
    /// `SyncAggregate` (Altair).
    SyncAggregate<E> {
        sync_committee_bits: BitVector<E::SyncCommitteeSize>,
        sync_committee_signature: BLSSignature,
    }
}

container! {
    /// `SyncCommittee` (Altair).
    SyncCommittee<E> {
        pubkeys: FixedVector<BLSPubkey, E::SyncCommitteeSize>,
        aggregate_pubkey: BLSPubkey,
    }
}

impl<E: EthSpec> Default for SyncCommittee<E> {
    fn default() -> Self {
        Self { pubkeys: FixedVector::from_elem([0; 48]), aggregate_pubkey: [0; 48] }
    }
}

container! {
    /// `SyncCommitteeMessage` (Altair validator guide).
    SyncCommitteeMessage {
        slot: Slot,
        beacon_block_root: Root,
        validator_index: ValidatorIndex,
        signature: BLSSignature,
    }
}

container! {
    /// `SyncCommitteeContribution` (Altair validator guide).
    SyncCommitteeContribution<E> {
        slot: Slot,
        beacon_block_root: Root,
        subcommittee_index: u64,
        aggregation_bits: BitVector<E::SyncSubcommitteeSize>,
        signature: BLSSignature,
    }
}

container! {
    /// `ContributionAndProof` (Altair validator guide).
    ContributionAndProof<E> {
        aggregator_index: ValidatorIndex,
        contribution: SyncCommitteeContribution<E>,
        selection_proof: BLSSignature,
    }
}

container! {
    /// `SignedContributionAndProof` (Altair validator guide).
    SignedContributionAndProof<E> { message: ContributionAndProof<E>, signature: BLSSignature }
}

container! {
    /// `SyncAggregatorSelectionData` (Altair validator guide).
    SyncAggregatorSelectionData { slot: Slot, subcommittee_index: u64 }
}

container! {
    /// `BLSToExecutionChange` (Capella).
    BLSToExecutionChange {
        validator_index: ValidatorIndex,
        from_bls_pubkey: BLSPubkey,
        to_execution_address: ExecutionAddress,
    }
}

container! {
    /// `SignedBLSToExecutionChange` (Capella).
    SignedBLSToExecutionChange { message: BLSToExecutionChange, signature: BLSSignature }
}

container! {
    #[default]
    /// `Withdrawal` (Capella).
    Withdrawal {
        index: WithdrawalIndex,
        validator_index: ValidatorIndex,
        address: ExecutionAddress,
        amount: Gwei,
    }
}

container! {
    #[default]
    /// `HistoricalSummary` (Capella).
    HistoricalSummary { block_summary_root: Root, state_summary_root: Root }
}

container! {
    /// `DepositRequest` (Electra).
    DepositRequest {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        signature: BLSSignature,
        index: u64,
    }
}

container! {
    /// `WithdrawalRequest` (Electra).
    WithdrawalRequest {
        source_address: ExecutionAddress,
        validator_pubkey: BLSPubkey,
        amount: Gwei,
    }
}

container! {
    /// `ConsolidationRequest` (Electra).
    ConsolidationRequest {
        source_address: ExecutionAddress,
        source_pubkey: BLSPubkey,
        target_pubkey: BLSPubkey,
    }
}

/// `Validator`. A state has more than a million of these, and their roots are most of the time of a state
/// root, so [`TreeHash`] is written out here.
#[derive(Debug, Clone, PartialEq, ssz_derive::Encode, ssz_derive::Decode)]
pub struct Validator {
    pub pubkey: BLSPubkey,
    pub withdrawal_credentials: Bytes32,
    pub effective_balance: Gwei,
    pub slashed: bool,
    pub activation_eligibility_epoch: Epoch,
    pub activation_epoch: Epoch,
    pub exit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
}

impl crate::caps::SszMaxLen for Validator {
    fn ssz_max_len() -> u64 {
        <Self as ssz::Decode>::ssz_fixed_len() as u64
    }
}

impl TreeHash for Validator {
    fn tree_hash_type() -> TreeHashType {
        TreeHashType::Container
    }

    fn tree_hash_packed_encoding(&self) -> PackedEncoding {
        unreachable!("a container is never packed")
    }

    fn tree_hash_packing_factor() -> usize {
        unreachable!("a container is never packed")
    }

    /// The root of the 8 fields, each pair of nodes hashed as one input of 64 bytes.
    fn tree_hash_root(&self) -> Hash256 {
        let mut pubkey = [0; 64];
        pubkey[..48].copy_from_slice(&self.pubkey);
        let keys = pair(&hash_fixed(&pubkey), &self.withdrawal_credentials.0);
        let balance = pair(&leaf(self.effective_balance), &leaf(self.slashed.into()));
        let activation =
            pair(&leaf(self.activation_eligibility_epoch), &leaf(self.activation_epoch));
        let exit = pair(&leaf(self.exit_epoch), &leaf(self.withdrawable_epoch));
        pair(&pair(&keys, &balance), &pair(&activation, &exit)).into()
    }
}

fn leaf(value: u64) -> [u8; 32] {
    let mut leaf = [0; 32];
    leaf[..8].copy_from_slice(&value.to_le_bytes());
    leaf
}

fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut nodes = [0; 64];
    nodes[..32].copy_from_slice(left);
    nodes[32..].copy_from_slice(right);
    hash_fixed(&nodes)
}

container! {
    /// `PendingDeposit` (Electra).
    PendingDeposit {
        pubkey: BLSPubkey,
        withdrawal_credentials: Bytes32,
        amount: Gwei,
        signature: BLSSignature,
        slot: Slot,
    }
}

container! {
    #[default]
    /// `PendingPartialWithdrawal` (Electra).
    PendingPartialWithdrawal {
        validator_index: ValidatorIndex,
        amount: Gwei,
        withdrawable_epoch: Epoch,
    }
}

container! {
    #[default]
    /// `PendingConsolidation` (Electra).
    PendingConsolidation { source_index: ValidatorIndex, target_index: ValidatorIndex }
}

container! {
    /// `MatrixEntry` (`fulu/das-core.md`).
    MatrixEntry<E> {
        cell: Cell<E>,
        kzg_proof: KZGProof,
        column_index: ColumnIndex,
        row_index: RowIndex,
    }
}

container! {
    /// `DataColumnsByRootIdentifier` (`fulu/p2p-interface.md`).
    DataColumnsByRootIdentifier<E> { block_root: Root, columns: DataColumnIndices<E> }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::hex;

    use super::*;

    /// consensus-specs v1.7.0-beta.4, `minimal/fulu/ssz_static/Validator/ssz_random`, cases 0 and 1.
    const SPEC_VALIDATORS: [(Validator, [u8; 32]); 2] = [
        (
            Validator {
                pubkey: hex!("6ad06994ccba01180b8c7c907cc065115513f4216b65347f28071c3368749941ecd495a4ece01ecf65325c1dd1b792ce"),
                withdrawal_credentials: Hash256::new(hex!(
                    "9b18f3510a91ec4d367159fae74fb2ef7aeab6cbedb820d2bf54ec19e4a4c051"
                )),
                effective_balance: 7231636064706412340,
                slashed: false,
                activation_eligibility_epoch: 15927225508770137464,
                activation_epoch: 9680140811723515770,
                exit_epoch: 17585035653615245019,
                withdrawable_epoch: 17004975317523177704,
            },
            hex!("0ed377e4a4bb20f4f8cf04db07d326d6890fc92b7aeb22618df584becb40ab2e"),
        ),
        (
            Validator {
                pubkey: hex!("2d4846a96084176bac00955fef8912e83553a473ea9e7234e6025b078e35af398173359589fe72d751e0b07ce5a1bb04"),
                withdrawal_credentials: Hash256::new(hex!(
                    "07c82453b205a56cf1c0c803bd73f9985a90f60566365b346cb177b2609e010a"
                )),
                effective_balance: 14117173469115429128,
                slashed: true,
                activation_eligibility_epoch: 223536839534470034,
                activation_epoch: 18099427764700042212,
                exit_epoch: 7144587401915150474,
                withdrawable_epoch: 3815833315809320689,
            },
            hex!("f0f28cc28b578de00e7959e99418c45a180a305434c11865fd7c8dd6f7391e4a"),
        ),
    ];

    #[test]
    fn a_validator_has_the_root_of_the_spec_vector() {
        for (validator, root) in SPEC_VALIDATORS {
            assert_eq!(validator.tree_hash_root().0, root);
        }
    }

    const KAT_PUBKEY: BLSPubkey = hex!("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30");

    /// A validator of `KAT_PUBKEY` with the given balance, and activation and exit epochs.
    fn kat_validator(effective_balance: Gwei, activation: Epoch, exit: Epoch) -> Validator {
        Validator {
            pubkey: KAT_PUBKEY,
            withdrawal_credentials: Hash256::new(hex!(
                "010000000000000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3"
            )),
            effective_balance,
            slashed: false,
            activation_eligibility_epoch: activation,
            activation_epoch: activation,
            exit_epoch: exit,
            withdrawable_epoch: exit,
        }
    }

    /// remerkleable 0.1.28, whose `Validator` also gives the roots of `SPEC_VALIDATORS`: the validator
    /// of only zeros, one whose four epochs are `FAR_FUTURE_EPOCH`, and an active one of genesis.
    const KAT_ROOTS: [[u8; 32]; 3] = [
        hex!("fa324a462bcb0f10c24c9e17c326a4e0ebad204feced523eccaf346c686f06ee"),
        hex!("d01cae185a7f42300bab33704df98a0523247545f01b68dd2d67d3ab1ca655a1"),
        hex!("ff0c3d101b3f2959a8782e8d2364af86162bb14d77f209350a301539577a56fd"),
    ];

    #[test]
    fn a_validator_of_zeros_and_of_far_future_epochs_has_the_known_root() {
        let zero = Validator {
            pubkey: [0; 48],
            withdrawal_credentials: Hash256::ZERO,
            ..kat_validator(0, 0, 0)
        };
        let waits = kat_validator(0, FAR_FUTURE_EPOCH, FAR_FUTURE_EPOCH);
        let active = kat_validator(32_000_000_000, 0, FAR_FUTURE_EPOCH);
        for (validator, root) in [zero, waits, active].into_iter().zip(KAT_ROOTS) {
            assert_eq!(validator.tree_hash_root().0, root, "{validator:?}");
        }
    }

    #[test]
    fn a_validator_has_one_length() {
        assert_eq!(<Validator as crate::caps::SszMaxLen>::ssz_max_len(), 121);
    }
}

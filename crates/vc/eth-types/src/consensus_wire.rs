//! `From` / `TryFrom` between Beacon-API containers and `consensus-types`.
//!
//! Beacon-API types stay in this crate because they carry serde. Each adapter
//! copies fields onto the `consensus-types` container with the same SSZ shape.
//! A round trip preserves the SSZ bytes and `hash_tree_root`.
//!
//! Electra attestations map to `fulu` (the Electra shape Fulu inherits). Gloas
//! progressive attestations are a different shape and are not used here.
//! `SyncAggregatorSelectionData` is the `consensus-types` container itself.
//! Electra/Fulu bodies map to `fulu::BeaconBlockBody`. `BeaconBlock` and
//! `SignedBeaconBlock` stay: their body is opaque SSZ bytes. Blinded bodies,
//! Deneb bodies, and pre-Electra containers stay in this crate.

use consensus_types::common::Deposit as CtDeposit;
use consensus_types::common::{
    AttestationData as CtAttestationData, BLSToExecutionChange as CtBlsToExecutionChange,
    BeaconBlockHeader as CtBeaconBlockHeader, Checkpoint as CtCheckpoint,
    ContributionAndProof as CtContributionAndProof, DepositData as CtDepositData,
    DepositMessage as CtDepositMessage, Eth1Data as CtEth1Data, Fork as CtFork,
    ForkData as CtForkData, ProposerSlashing as CtProposerSlashing,
    SignedBLSToExecutionChange as CtSignedBlsToExecutionChange,
    SignedBeaconBlockHeader as CtSignedBeaconBlockHeader,
    SignedContributionAndProof as CtSignedContributionAndProof,
    SignedVoluntaryExit as CtSignedVoluntaryExit, SigningData as CtSigningData,
    SyncAggregate as CtSyncAggregate, SyncCommitteeContribution as CtSyncCommitteeContribution,
    SyncCommitteeMessage as CtSyncCommitteeMessage, VoluntaryExit as CtVoluntaryExit,
    Withdrawal as CtWithdrawal, WithdrawalRequest as CtWithdrawalRequest,
};
use consensus_types::common::{
    ConsolidationRequest as CtConsolidationRequest, DepositRequest as CtDepositRequest,
};
use consensus_types::fulu::{
    AggregateAndProof as CtAggregateAndProof, Attestation as CtFuluAttestation,
    AttesterSlashing as CtAttesterSlashing, BeaconBlockBody as CtBeaconBlockBody,
    ExecutionPayload as CtExecutionPayload, ExecutionPayloadHeader as CtExecutionPayloadHeader,
    ExecutionRequests as CtExecutionRequests, IndexedAttestation as CtIndexedAttestation,
    SignedAggregateAndProof as CtSignedAggregateAndProof,
};
use consensus_types::gloas::{
    PayloadAttestationData as CtPayloadAttestationData,
    PayloadAttestationMessage as CtPayloadAttestationMessage,
    ProposerPreferences as CtProposerPreferences,
    SignedProposerPreferences as CtSignedProposerPreferences,
};
use consensus_types::primitives::{Address, B256, U256};
use consensus_types::Mainnet;
use ssz::{BitList, BitVector, Decode, Encode};
use ssz_types::typenum::Unsigned;
use ssz_types::{FixedVector, VariableList};

use crate::aggregation::{
    ElectraAggregateAndProof, ElectraAttestation, SignedElectraAggregateAndProof,
};
use crate::block_body::{
    AttesterSlashingElectra, BeaconBlockBodyElectra,
    BlsToExecutionChange as BodyBlsToExecutionChange, ConsolidationRequest, Deposit,
    DepositRequest, Eth1Data, ExecutionPayload, ExecutionPayloadHeader, ExecutionRequests,
    IndexedAttestationElectra, ProposerSlashing, SignedBeaconBlockHeader,
    SignedBlsToExecutionChange as BodySignedBlsToExecutionChange, SyncAggregate, Uint256,
    Withdrawal, WithdrawalRequest,
};
use crate::deposit::{
    BLSToExecutionChange, DepositData, DepositMessage, SignedBLSToExecutionChange,
};
use crate::payload_attestation::{PayloadAttestationData, PayloadAttestationMessage};
use crate::proposer_preferences::{ProposerPreferences, SignedProposerPreferences};
use crate::sync_committee::{
    ContributionAndProof, SignedContributionAndProof, SyncCommitteeContribution,
    SyncCommitteeMessage,
};
use crate::{
    AttestationData, BeaconBlockHeader, Checkpoint, Fork, ForkData, SignedVoluntaryExit,
    SigningData, VoluntaryExit,
};

/// A Beacon-API value cannot be copied onto its `consensus-types` twin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConsensusWireError {
    /// `signature` is not the spec `Bytes96` length.
    #[error("BLS signature must be 96 bytes, got {len}")]
    SignatureLength { len: usize },
    /// SSZ bytes are not a `Bitlist[limit]` (missing sentinel, excess bits, or over the limit).
    #[error("bitlist is not a valid Bitlist[{limit}] ({len} bytes)")]
    BitList { limit: u64, len: usize },
    /// SSZ bytes are not a `Bitvector` of `expected` bytes.
    #[error("bitvector must be {expected} bytes, got {len}")]
    BitVectorLength { expected: usize, len: usize },
    /// A `List` is longer than its spec limit.
    #[error("list length {len} exceeds {limit}")]
    ListLength { limit: u64, len: usize },
    /// A `Vector` does not have its spec length.
    #[error("vector must hold {limit} items, got {len}")]
    VectorLength { limit: u64, len: usize },
}

/// `C` is the `consensus-types` twin of `Self`.
///
/// `C` is a type parameter. The fork-name gate flags a `type` alias when a
/// macro metavariable is on its right-hand side.
trait FieldWire<C>: Sized {
    fn to_consensus(self) -> C;
    fn from_consensus(value: C) -> Self;
}

impl FieldWire<u64> for u64 {
    fn to_consensus(self) -> u64 {
        self
    }

    fn from_consensus(value: u64) -> Self {
        value
    }
}

impl FieldWire<bool> for bool {
    fn to_consensus(self) -> bool {
        self
    }

    fn from_consensus(value: bool) -> Self {
        value
    }
}

impl FieldWire<[u8; 4]> for [u8; 4] {
    fn to_consensus(self) -> [u8; 4] {
        self
    }

    fn from_consensus(value: [u8; 4]) -> Self {
        value
    }
}

impl FieldWire<[u8; 48]> for [u8; 48] {
    fn to_consensus(self) -> [u8; 48] {
        self
    }

    fn from_consensus(value: [u8; 48]) -> Self {
        value
    }
}

impl FieldWire<[u8; 96]> for [u8; 96] {
    fn to_consensus(self) -> [u8; 96] {
        self
    }

    fn from_consensus(value: [u8; 96]) -> Self {
        value
    }
}

impl FieldWire<B256> for [u8; 32] {
    fn to_consensus(self) -> B256 {
        B256::from(self)
    }

    fn from_consensus(value: B256) -> Self {
        value.0
    }
}

impl FieldWire<Address> for [u8; 20] {
    fn to_consensus(self) -> Address {
        Address::from(self)
    }

    fn from_consensus(value: Address) -> Self {
        value.0 .0
    }
}

impl FieldWire<U256> for Uint256 {
    fn to_consensus(self) -> U256 {
        U256::from_le_bytes(self.0)
    }

    fn from_consensus(value: U256) -> Self {
        Self(value.to_le_bytes())
    }
}

fn signature_array(bytes: Vec<u8>) -> Result<[u8; 96], ConsensusWireError> {
    let len = bytes.len();
    bytes.try_into().map_err(|_| ConsensusWireError::SignatureLength { len })
}

fn bitlist_from_ssz<N>(bytes: &[u8]) -> Result<BitList<N>, ConsensusWireError>
where
    N: Unsigned + Clone,
{
    BitList::<N>::from_ssz_bytes(bytes)
        .map_err(|_| ConsensusWireError::BitList { limit: N::to_u64(), len: bytes.len() })
}

fn bitvector_from_ssz<N>(bytes: &[u8]) -> Result<BitVector<N>, ConsensusWireError>
where
    N: Unsigned + Clone,
{
    let expected = N::to_usize().div_ceil(8);
    BitVector::<N>::from_ssz_bytes(bytes)
        .map_err(|_| ConsensusWireError::BitVectorLength { expected, len: bytes.len() })
}

macro_rules! wire_struct {
    ($eth:ty, $ct:ty, $($field:ident),+ $(,)?) => {
        impl From<$eth> for $ct {
            fn from(value: $eth) -> Self {
                Self {
                    $($field: FieldWire::to_consensus(value.$field),)+
                }
            }
        }

        impl From<$ct> for $eth {
            fn from(value: $ct) -> Self {
                Self {
                    $($field: FieldWire::from_consensus(value.$field),)+
                }
            }
        }

        impl FieldWire<$ct> for $eth {
            fn to_consensus(self) -> $ct {
                self.into()
            }

            fn from_consensus(value: $ct) -> Self {
                value.into()
            }
        }
    };
}

wire_struct!(Checkpoint, CtCheckpoint, epoch, root);
wire_struct!(Fork, CtFork, previous_version, current_version, epoch);
wire_struct!(ForkData, CtForkData, current_version, genesis_validators_root);
wire_struct!(SigningData, CtSigningData, object_root, domain);
wire_struct!(AttestationData, CtAttestationData, slot, index, beacon_block_root, source, target);
wire_struct!(VoluntaryExit, CtVoluntaryExit, epoch, validator_index);
wire_struct!(DepositMessage, CtDepositMessage, pubkey, withdrawal_credentials, amount);
wire_struct!(DepositData, CtDepositData, pubkey, withdrawal_credentials, amount, signature);
wire_struct!(
    BLSToExecutionChange,
    CtBlsToExecutionChange,
    validator_index,
    from_bls_pubkey,
    to_execution_address
);
wire_struct!(
    BodyBlsToExecutionChange,
    CtBlsToExecutionChange,
    validator_index,
    from_bls_pubkey,
    to_execution_address
);
wire_struct!(
    BeaconBlockHeader,
    CtBeaconBlockHeader,
    slot,
    proposer_index,
    parent_root,
    state_root,
    body_root
);
wire_struct!(Eth1Data, CtEth1Data, deposit_root, deposit_count, block_hash);
wire_struct!(SignedBeaconBlockHeader, CtSignedBeaconBlockHeader, message, signature);
wire_struct!(ProposerSlashing, CtProposerSlashing, signed_header_1, signed_header_2);
wire_struct!(Withdrawal, CtWithdrawal, index, validator_index, address, amount);
wire_struct!(
    PayloadAttestationData,
    CtPayloadAttestationData,
    beacon_block_root,
    slot,
    payload_present,
    blob_data_available
);
wire_struct!(
    ProposerPreferences,
    CtProposerPreferences,
    dependent_root,
    proposal_slot,
    validator_index,
    fee_recipient,
    target_gas_limit
);

impl TryFrom<SignedVoluntaryExit> for CtSignedVoluntaryExit {
    type Error = ConsensusWireError;

    fn try_from(value: SignedVoluntaryExit) -> Result<Self, Self::Error> {
        Ok(Self { message: value.message.into(), signature: signature_array(value.signature)? })
    }
}

impl From<CtSignedVoluntaryExit> for SignedVoluntaryExit {
    fn from(value: CtSignedVoluntaryExit) -> Self {
        Self { message: value.message.into(), signature: value.signature.to_vec() }
    }
}

impl TryFrom<SignedBLSToExecutionChange> for CtSignedBlsToExecutionChange {
    type Error = ConsensusWireError;

    fn try_from(value: SignedBLSToExecutionChange) -> Result<Self, Self::Error> {
        Ok(Self { message: value.message.into(), signature: signature_array(value.signature)? })
    }
}

impl From<CtSignedBlsToExecutionChange> for SignedBLSToExecutionChange {
    fn from(value: CtSignedBlsToExecutionChange) -> Self {
        Self { message: value.message.into(), signature: value.signature.to_vec() }
    }
}

wire_struct!(BodySignedBlsToExecutionChange, CtSignedBlsToExecutionChange, message, signature);

impl TryFrom<PayloadAttestationMessage> for CtPayloadAttestationMessage {
    type Error = ConsensusWireError;

    fn try_from(value: PayloadAttestationMessage) -> Result<Self, Self::Error> {
        Ok(Self {
            validator_index: value.validator_index,
            data: value.data.into(),
            signature: signature_array(value.signature)?,
        })
    }
}

impl From<CtPayloadAttestationMessage> for PayloadAttestationMessage {
    fn from(value: CtPayloadAttestationMessage) -> Self {
        Self {
            validator_index: value.validator_index,
            data: value.data.into(),
            signature: value.signature.to_vec(),
        }
    }
}

impl TryFrom<SignedProposerPreferences> for CtSignedProposerPreferences {
    type Error = ConsensusWireError;

    fn try_from(value: SignedProposerPreferences) -> Result<Self, Self::Error> {
        Ok(Self { message: value.message.into(), signature: signature_array(value.signature)? })
    }
}

impl From<CtSignedProposerPreferences> for SignedProposerPreferences {
    fn from(value: CtSignedProposerPreferences) -> Self {
        Self { message: value.message.into(), signature: value.signature.to_vec() }
    }
}

fn deposit_proof_to(
    proof: FixedVector<[u8; 32], crate::block_body::DepositProofLength>,
) -> FixedVector<B256, consensus_types::preset::DepositProofLength> {
    FixedVector::new(proof.into_iter().map(B256::from).collect())
        .expect("deposit proof length is DEPOSIT_CONTRACT_TREE_DEPTH + 1")
}

fn deposit_proof_from(
    proof: FixedVector<B256, consensus_types::preset::DepositProofLength>,
) -> FixedVector<[u8; 32], crate::block_body::DepositProofLength> {
    FixedVector::new(proof.into_iter().map(|node| node.0).collect())
        .expect("deposit proof length is DEPOSIT_CONTRACT_TREE_DEPTH + 1")
}

impl From<Deposit> for CtDeposit {
    fn from(value: Deposit) -> Self {
        Self { proof: deposit_proof_to(value.proof), data: value.data.into() }
    }
}

impl From<CtDeposit> for Deposit {
    fn from(value: CtDeposit) -> Self {
        Self { proof: deposit_proof_from(value.proof), data: value.data.into() }
    }
}

impl From<IndexedAttestationElectra> for CtIndexedAttestation<Mainnet> {
    fn from(value: IndexedAttestationElectra) -> Self {
        Self {
            attesting_indices: value.attesting_indices,
            data: value.data.into(),
            signature: value.signature,
        }
    }
}

impl From<CtIndexedAttestation<Mainnet>> for IndexedAttestationElectra {
    fn from(value: CtIndexedAttestation<Mainnet>) -> Self {
        Self {
            attesting_indices: value.attesting_indices,
            data: value.data.into(),
            signature: value.signature,
        }
    }
}

impl From<AttesterSlashingElectra> for CtAttesterSlashing<Mainnet> {
    fn from(value: AttesterSlashingElectra) -> Self {
        Self {
            attestation_1: value.attestation_1.into(),
            attestation_2: value.attestation_2.into(),
        }
    }
}

impl From<CtAttesterSlashing<Mainnet>> for AttesterSlashingElectra {
    fn from(value: CtAttesterSlashing<Mainnet>) -> Self {
        Self {
            attestation_1: value.attestation_1.into(),
            attestation_2: value.attestation_2.into(),
        }
    }
}

impl TryFrom<ElectraAttestation> for CtFuluAttestation<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: ElectraAttestation) -> Result<Self, Self::Error> {
        Ok(Self {
            aggregation_bits: bitlist_from_ssz(&value.aggregation_bits)?,
            data: value.data.into(),
            signature: signature_array(value.signature)?,
            committee_bits: bitvector_from_ssz(&value.committee_bits)?,
        })
    }
}

impl From<CtFuluAttestation<Mainnet>> for ElectraAttestation {
    fn from(value: CtFuluAttestation<Mainnet>) -> Self {
        Self {
            aggregation_bits: value.aggregation_bits.as_ssz_bytes(),
            data: value.data.into(),
            signature: value.signature.to_vec(),
            committee_bits: value.committee_bits.as_ssz_bytes(),
        }
    }
}

impl TryFrom<ElectraAggregateAndProof> for CtAggregateAndProof<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: ElectraAggregateAndProof) -> Result<Self, Self::Error> {
        Ok(Self {
            aggregator_index: value.aggregator_index,
            aggregate: value.aggregate.try_into()?,
            selection_proof: signature_array(value.selection_proof)?,
        })
    }
}

impl From<CtAggregateAndProof<Mainnet>> for ElectraAggregateAndProof {
    fn from(value: CtAggregateAndProof<Mainnet>) -> Self {
        Self {
            aggregator_index: value.aggregator_index,
            aggregate: value.aggregate.into(),
            selection_proof: value.selection_proof.to_vec(),
        }
    }
}

impl TryFrom<SignedElectraAggregateAndProof> for CtSignedAggregateAndProof<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: SignedElectraAggregateAndProof) -> Result<Self, Self::Error> {
        Ok(Self {
            message: value.message.try_into()?,
            signature: signature_array(value.signature)?,
        })
    }
}

impl From<CtSignedAggregateAndProof<Mainnet>> for SignedElectraAggregateAndProof {
    fn from(value: CtSignedAggregateAndProof<Mainnet>) -> Self {
        Self { message: value.message.into(), signature: value.signature.to_vec() }
    }
}

impl TryFrom<SyncCommitteeMessage> for CtSyncCommitteeMessage {
    type Error = ConsensusWireError;

    fn try_from(value: SyncCommitteeMessage) -> Result<Self, Self::Error> {
        Ok(Self {
            slot: value.slot,
            beacon_block_root: FieldWire::to_consensus(value.beacon_block_root),
            validator_index: value.validator_index,
            signature: signature_array(value.signature)?,
        })
    }
}

impl From<CtSyncCommitteeMessage> for SyncCommitteeMessage {
    fn from(value: CtSyncCommitteeMessage) -> Self {
        Self {
            slot: value.slot,
            beacon_block_root: FieldWire::from_consensus(value.beacon_block_root),
            validator_index: value.validator_index,
            signature: value.signature.to_vec(),
        }
    }
}

impl TryFrom<SyncCommitteeContribution> for CtSyncCommitteeContribution<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: SyncCommitteeContribution) -> Result<Self, Self::Error> {
        Ok(Self {
            slot: value.slot,
            beacon_block_root: FieldWire::to_consensus(value.beacon_block_root),
            subcommittee_index: value.subcommittee_index,
            aggregation_bits: bitvector_from_ssz(&value.aggregation_bits)?,
            signature: signature_array(value.signature)?,
        })
    }
}

impl From<CtSyncCommitteeContribution<Mainnet>> for SyncCommitteeContribution {
    fn from(value: CtSyncCommitteeContribution<Mainnet>) -> Self {
        Self {
            slot: value.slot,
            beacon_block_root: FieldWire::from_consensus(value.beacon_block_root),
            subcommittee_index: value.subcommittee_index,
            aggregation_bits: value.aggregation_bits.as_ssz_bytes(),
            signature: value.signature.to_vec(),
        }
    }
}

impl TryFrom<ContributionAndProof> for CtContributionAndProof<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: ContributionAndProof) -> Result<Self, Self::Error> {
        Ok(Self {
            aggregator_index: value.aggregator_index,
            contribution: value.contribution.try_into()?,
            selection_proof: signature_array(value.selection_proof)?,
        })
    }
}

impl From<CtContributionAndProof<Mainnet>> for ContributionAndProof {
    fn from(value: CtContributionAndProof<Mainnet>) -> Self {
        Self {
            aggregator_index: value.aggregator_index,
            contribution: value.contribution.into(),
            selection_proof: value.selection_proof.to_vec(),
        }
    }
}

impl TryFrom<SignedContributionAndProof> for CtSignedContributionAndProof<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: SignedContributionAndProof) -> Result<Self, Self::Error> {
        Ok(Self {
            message: value.message.try_into()?,
            signature: signature_array(value.signature)?,
        })
    }
}

impl From<CtSignedContributionAndProof<Mainnet>> for SignedContributionAndProof {
    fn from(value: CtSignedContributionAndProof<Mainnet>) -> Self {
        Self { message: value.message.into(), signature: value.signature.to_vec() }
    }
}

wire_struct!(
    DepositRequest,
    CtDepositRequest,
    pubkey,
    withdrawal_credentials,
    amount,
    signature,
    index
);
wire_struct!(WithdrawalRequest, CtWithdrawalRequest, source_address, validator_pubkey, amount);
wire_struct!(
    ConsolidationRequest,
    CtConsolidationRequest,
    source_address,
    source_pubkey,
    target_pubkey
);

fn bounded_list<T, N: Unsigned>(items: Vec<T>) -> Result<VariableList<T, N>, ConsensusWireError> {
    let len = items.len();
    VariableList::new(items).map_err(|_| ConsensusWireError::ListLength { limit: N::to_u64(), len })
}

fn bounded_vector<T, N: Unsigned>(items: Vec<T>) -> Result<FixedVector<T, N>, ConsensusWireError> {
    let len = items.len();
    FixedVector::new(items)
        .map_err(|_| ConsensusWireError::VectorLength { limit: N::to_u64(), len })
}

fn map_list<T, U, N: Unsigned>(
    list: VariableList<T, N>,
    f: impl FnMut(T) -> Result<U, ConsensusWireError>,
) -> Result<VariableList<U, N>, ConsensusWireError> {
    let items = list.into_iter().map(f).collect::<Result<Vec<_>, _>>()?;
    bounded_list(items)
}

fn map_byte_lists<N: Unsigned, M: Unsigned>(
    list: VariableList<VariableList<u8, M>, N>,
) -> Result<VariableList<VariableList<u8, M>, N>, ConsensusWireError> {
    map_list(list, |tx| map_list(tx, Ok))
}

fn sync_bits<N: Unsigned>(bits: &BitVector<N>) -> Result<BitVector<N>, ConsensusWireError> {
    bitvector_from_ssz(&bits.as_ssz_bytes())
}

impl TryFrom<SyncAggregate> for CtSyncAggregate<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: SyncAggregate) -> Result<Self, Self::Error> {
        Ok(Self {
            sync_committee_bits: sync_bits(&value.sync_committee_bits)?,
            sync_committee_signature: value.sync_committee_signature,
        })
    }
}

impl TryFrom<CtSyncAggregate<Mainnet>> for SyncAggregate {
    type Error = ConsensusWireError;

    fn try_from(value: CtSyncAggregate<Mainnet>) -> Result<Self, Self::Error> {
        Ok(Self {
            sync_committee_bits: sync_bits(&value.sync_committee_bits)?,
            sync_committee_signature: value.sync_committee_signature,
        })
    }
}

fn execution_payload_to(
    value: ExecutionPayload,
) -> Result<CtExecutionPayload<Mainnet>, ConsensusWireError> {
    Ok(CtExecutionPayload {
        parent_hash: FieldWire::to_consensus(value.parent_hash),
        fee_recipient: FieldWire::to_consensus(value.fee_recipient),
        state_root: FieldWire::to_consensus(value.state_root),
        receipts_root: FieldWire::to_consensus(value.receipts_root),
        logs_bloom: bounded_vector(value.logs_bloom.into_iter().collect())?,
        prev_randao: FieldWire::to_consensus(value.prev_randao),
        block_number: value.block_number,
        gas_limit: value.gas_limit,
        gas_used: value.gas_used,
        timestamp: value.timestamp,
        extra_data: map_list(value.extra_data, Ok)?,
        base_fee_per_gas: FieldWire::to_consensus(value.base_fee_per_gas),
        block_hash: FieldWire::to_consensus(value.block_hash),
        transactions: map_byte_lists(value.transactions)?,
        withdrawals: map_list(value.withdrawals, |item| Ok(CtWithdrawal::from(item)))?,
        blob_gas_used: value.blob_gas_used,
        excess_blob_gas: value.excess_blob_gas,
    })
}

fn execution_payload_from(
    value: CtExecutionPayload<Mainnet>,
) -> Result<ExecutionPayload, ConsensusWireError> {
    Ok(ExecutionPayload {
        parent_hash: FieldWire::from_consensus(value.parent_hash),
        fee_recipient: FieldWire::from_consensus(value.fee_recipient),
        state_root: FieldWire::from_consensus(value.state_root),
        receipts_root: FieldWire::from_consensus(value.receipts_root),
        logs_bloom: bounded_vector(value.logs_bloom.into_iter().collect())?,
        prev_randao: FieldWire::from_consensus(value.prev_randao),
        block_number: value.block_number,
        gas_limit: value.gas_limit,
        gas_used: value.gas_used,
        timestamp: value.timestamp,
        extra_data: map_list(value.extra_data, Ok)?,
        base_fee_per_gas: FieldWire::from_consensus(value.base_fee_per_gas),
        block_hash: FieldWire::from_consensus(value.block_hash),
        transactions: map_byte_lists(value.transactions)?,
        withdrawals: map_list(value.withdrawals, |item| Ok(Withdrawal::from(item)))?,
        blob_gas_used: value.blob_gas_used,
        excess_blob_gas: value.excess_blob_gas,
    })
}

impl TryFrom<ExecutionPayload> for CtExecutionPayload<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: ExecutionPayload) -> Result<Self, Self::Error> {
        execution_payload_to(value)
    }
}

impl TryFrom<CtExecutionPayload<Mainnet>> for ExecutionPayload {
    type Error = ConsensusWireError;

    fn try_from(value: CtExecutionPayload<Mainnet>) -> Result<Self, Self::Error> {
        execution_payload_from(value)
    }
}

fn execution_payload_header_to(
    value: ExecutionPayloadHeader,
) -> Result<CtExecutionPayloadHeader<Mainnet>, ConsensusWireError> {
    Ok(CtExecutionPayloadHeader {
        parent_hash: FieldWire::to_consensus(value.parent_hash),
        fee_recipient: FieldWire::to_consensus(value.fee_recipient),
        state_root: FieldWire::to_consensus(value.state_root),
        receipts_root: FieldWire::to_consensus(value.receipts_root),
        logs_bloom: bounded_vector(value.logs_bloom.into_iter().collect())?,
        prev_randao: FieldWire::to_consensus(value.prev_randao),
        block_number: value.block_number,
        gas_limit: value.gas_limit,
        gas_used: value.gas_used,
        timestamp: value.timestamp,
        extra_data: map_list(value.extra_data, Ok)?,
        base_fee_per_gas: FieldWire::to_consensus(value.base_fee_per_gas),
        block_hash: FieldWire::to_consensus(value.block_hash),
        transactions_root: FieldWire::to_consensus(value.transactions_root),
        withdrawals_root: FieldWire::to_consensus(value.withdrawals_root),
        blob_gas_used: value.blob_gas_used,
        excess_blob_gas: value.excess_blob_gas,
    })
}

fn execution_payload_header_from(
    value: CtExecutionPayloadHeader<Mainnet>,
) -> Result<ExecutionPayloadHeader, ConsensusWireError> {
    Ok(ExecutionPayloadHeader {
        parent_hash: FieldWire::from_consensus(value.parent_hash),
        fee_recipient: FieldWire::from_consensus(value.fee_recipient),
        state_root: FieldWire::from_consensus(value.state_root),
        receipts_root: FieldWire::from_consensus(value.receipts_root),
        logs_bloom: bounded_vector(value.logs_bloom.into_iter().collect())?,
        prev_randao: FieldWire::from_consensus(value.prev_randao),
        block_number: value.block_number,
        gas_limit: value.gas_limit,
        gas_used: value.gas_used,
        timestamp: value.timestamp,
        extra_data: map_list(value.extra_data, Ok)?,
        base_fee_per_gas: FieldWire::from_consensus(value.base_fee_per_gas),
        block_hash: FieldWire::from_consensus(value.block_hash),
        transactions_root: FieldWire::from_consensus(value.transactions_root),
        withdrawals_root: FieldWire::from_consensus(value.withdrawals_root),
        blob_gas_used: value.blob_gas_used,
        excess_blob_gas: value.excess_blob_gas,
    })
}

impl TryFrom<ExecutionPayloadHeader> for CtExecutionPayloadHeader<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: ExecutionPayloadHeader) -> Result<Self, Self::Error> {
        execution_payload_header_to(value)
    }
}

impl TryFrom<CtExecutionPayloadHeader<Mainnet>> for ExecutionPayloadHeader {
    type Error = ConsensusWireError;

    fn try_from(value: CtExecutionPayloadHeader<Mainnet>) -> Result<Self, Self::Error> {
        execution_payload_header_from(value)
    }
}

fn execution_requests_to(
    value: ExecutionRequests,
) -> Result<CtExecutionRequests<Mainnet>, ConsensusWireError> {
    Ok(CtExecutionRequests {
        deposits: map_list(value.deposits, |item| Ok(CtDepositRequest::from(item)))?,
        withdrawals: map_list(value.withdrawals, |item| Ok(CtWithdrawalRequest::from(item)))?,
        consolidations: map_list(value.consolidations, |item| {
            Ok(CtConsolidationRequest::from(item))
        })?,
    })
}

fn execution_requests_from(
    value: CtExecutionRequests<Mainnet>,
) -> Result<ExecutionRequests, ConsensusWireError> {
    Ok(ExecutionRequests {
        deposits: map_list(value.deposits, |item| Ok(DepositRequest::from(item)))?,
        withdrawals: map_list(value.withdrawals, |item| Ok(WithdrawalRequest::from(item)))?,
        consolidations: map_list(value.consolidations, |item| {
            Ok(ConsolidationRequest::from(item))
        })?,
    })
}

impl TryFrom<ExecutionRequests> for CtExecutionRequests<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: ExecutionRequests) -> Result<Self, Self::Error> {
        execution_requests_to(value)
    }
}

impl TryFrom<CtExecutionRequests<Mainnet>> for ExecutionRequests {
    type Error = ConsensusWireError;

    fn try_from(value: CtExecutionRequests<Mainnet>) -> Result<Self, Self::Error> {
        execution_requests_from(value)
    }
}

fn beacon_block_body_to(
    value: BeaconBlockBodyElectra,
) -> Result<CtBeaconBlockBody<Mainnet>, ConsensusWireError> {
    Ok(CtBeaconBlockBody {
        randao_reveal: value.randao_reveal,
        eth1_data: value.eth1_data.into(),
        graffiti: FieldWire::to_consensus(value.graffiti),
        proposer_slashings: map_list(value.proposer_slashings, |item| Ok(item.into()))?,
        attester_slashings: map_list(value.attester_slashings, |item| Ok(item.into()))?,
        attestations: map_list(value.attestations, |item| item.try_into())?,
        deposits: map_list(value.deposits, |item| Ok(item.into()))?,
        voluntary_exits: map_list(value.voluntary_exits, |item| item.try_into())?,
        sync_aggregate: value.sync_aggregate.try_into()?,
        execution_payload: value.execution_payload.try_into()?,
        bls_to_execution_changes: map_list(value.bls_to_execution_changes, |item| Ok(item.into()))?,
        blob_kzg_commitments: map_list(value.blob_kzg_commitments, Ok)?,
        execution_requests: value.execution_requests.try_into()?,
    })
}

fn beacon_block_body_from(
    value: CtBeaconBlockBody<Mainnet>,
) -> Result<BeaconBlockBodyElectra, ConsensusWireError> {
    Ok(BeaconBlockBodyElectra {
        randao_reveal: value.randao_reveal,
        eth1_data: value.eth1_data.into(),
        graffiti: FieldWire::from_consensus(value.graffiti),
        proposer_slashings: map_list(value.proposer_slashings, |item| Ok(item.into()))?,
        attester_slashings: map_list(value.attester_slashings, |item| Ok(item.into()))?,
        attestations: map_list(value.attestations, |item| Ok(item.into()))?,
        deposits: map_list(value.deposits, |item| Ok(item.into()))?,
        voluntary_exits: map_list(value.voluntary_exits, |item| Ok(item.into()))?,
        sync_aggregate: value.sync_aggregate.try_into()?,
        execution_payload: value.execution_payload.try_into()?,
        bls_to_execution_changes: map_list(value.bls_to_execution_changes, |item| Ok(item.into()))?,
        blob_kzg_commitments: map_list(value.blob_kzg_commitments, Ok)?,
        execution_requests: value.execution_requests.try_into()?,
    })
}

impl TryFrom<BeaconBlockBodyElectra> for CtBeaconBlockBody<Mainnet> {
    type Error = ConsensusWireError;

    fn try_from(value: BeaconBlockBodyElectra) -> Result<Self, Self::Error> {
        beacon_block_body_to(value)
    }
}

impl TryFrom<CtBeaconBlockBody<Mainnet>> for BeaconBlockBodyElectra {
    type Error = ConsensusWireError;

    fn try_from(value: CtBeaconBlockBody<Mainnet>) -> Result<Self, Self::Error> {
        beacon_block_body_from(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyncAggregatorSelectionData;
    use consensus_types::preset::EthSpec;
    use ssz::{Decode, Encode};
    use ssz_types::typenum::Unsigned;
    use ssz_types::VariableList;
    use tree_hash::{MerkleHasher, TreeHash};

    fn root(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn assert_codec_round_trip<E, C>(eth: E)
    where
        E: Clone + PartialEq + std::fmt::Debug + Encode + TreeHash + From<C>,
        C: Clone + Encode + TreeHash + From<E>,
    {
        let consensus = C::from(eth.clone());
        assert_eq!(E::from(consensus.clone()), eth);
        assert_eq!(eth.as_ssz_bytes(), consensus.as_ssz_bytes());
        assert_eq!(eth.tree_hash_root(), consensus.tree_hash_root());
    }

    fn assert_try_codec_round_trip<E, C>(eth: E)
    where
        E: Clone + PartialEq + std::fmt::Debug + Encode + TreeHash + From<C>,
        C: Clone + Encode + TreeHash + TryFrom<E, Error = ConsensusWireError>,
    {
        let consensus = C::try_from(eth.clone()).expect("sample BLS signature is 96 bytes");
        assert_eq!(E::from(consensus.clone()), eth);
        assert_eq!(eth.as_ssz_bytes(), consensus.as_ssz_bytes());
        assert_eq!(eth.tree_hash_root(), consensus.tree_hash_root());
    }

    fn assert_try_bytes_and_root<E, C>(eth: E, eth_ssz: &[u8])
    where
        E: Clone + PartialEq + std::fmt::Debug + TreeHash + From<C>,
        C: Clone + Encode + TreeHash + TryFrom<E, Error = ConsensusWireError>,
    {
        let consensus = C::try_from(eth.clone()).expect("sample BLS signature is 96 bytes");
        assert_eq!(E::from(consensus.clone()), eth);
        assert_eq!(consensus.as_ssz_bytes(), eth_ssz);
        assert_eq!(eth.tree_hash_root(), consensus.tree_hash_root());
    }

    fn assert_try_both<E, C>(eth: E)
    where
        E: Clone
            + PartialEq
            + std::fmt::Debug
            + Encode
            + TreeHash
            + TryFrom<C, Error = ConsensusWireError>,
        C: Clone + Encode + TreeHash + TryFrom<E, Error = ConsensusWireError>,
    {
        let consensus = C::try_from(eth.clone()).expect("sample fits the consensus container");
        let back = E::try_from(consensus.clone()).expect("sample fits the eth container");
        assert_eq!(back, eth);
        assert_eq!(eth.as_ssz_bytes(), consensus.as_ssz_bytes());
        assert_eq!(eth.tree_hash_root(), consensus.tree_hash_root());
    }

    fn assert_rejects_bad_signatures<T, C>(build: impl Fn(Vec<u8>) -> T)
    where
        C: TryFrom<T, Error = ConsensusWireError> + std::fmt::Debug,
    {
        for len in [0usize, 95, 97] {
            let err = C::try_from(build(vec![0x11; len])).expect_err("bad signature length");
            assert_eq!(err, ConsensusWireError::SignatureLength { len });
        }
    }

    macro_rules! round_trip_test {
        ($name:ident, $ct:ty, $sample:expr) => {
            #[test]
            fn $name() {
                assert_codec_round_trip::<_, $ct>($sample);
            }
        };
    }

    fn sample_checkpoint() -> Checkpoint {
        Checkpoint { epoch: 7, root: root(0x11) }
    }

    fn sample_attestation_data() -> AttestationData {
        AttestationData {
            slot: 64,
            index: 3,
            beacon_block_root: root(0x22),
            source: Checkpoint { epoch: 1, root: root(0x33) },
            target: Checkpoint { epoch: 2, root: root(0x44) },
        }
    }

    fn sample_deposit_data() -> DepositData {
        DepositData {
            pubkey: [0xaa; 48],
            withdrawal_credentials: root(0xbb),
            amount: 32_000_000_000,
            signature: [0xcc; 96],
        }
    }

    fn sample_bls_change() -> BLSToExecutionChange {
        BLSToExecutionChange {
            validator_index: 42,
            from_bls_pubkey: [0xdd; 48],
            to_execution_address: [0xee; 20],
        }
    }

    fn sample_header() -> BeaconBlockHeader {
        BeaconBlockHeader {
            slot: 128,
            proposer_index: 9,
            parent_root: root(0x01),
            state_root: root(0x02),
            body_root: root(0x03),
        }
    }

    fn sample_signed_header() -> SignedBeaconBlockHeader {
        SignedBeaconBlockHeader { message: sample_header(), signature: [0x46; 96] }
    }

    fn sample_indexed(indices: Vec<u64>, sig: u8) -> IndexedAttestationElectra {
        IndexedAttestationElectra {
            attesting_indices: VariableList::new(indices)
                .expect("sample attesting indices fit MAX_VALIDATORS_PER_SLOT"),
            data: sample_attestation_data(),
            signature: [sig; 96],
        }
    }

    round_trip_test!(test_checkpoint_consensus_round_trip, CtCheckpoint, sample_checkpoint());
    round_trip_test!(
        test_fork_consensus_round_trip,
        CtFork,
        Fork { previous_version: [0, 0, 0, 1], current_version: [0, 0, 0, 2], epoch: 9 }
    );
    round_trip_test!(
        test_fork_data_consensus_round_trip,
        CtForkData,
        ForkData { current_version: [3, 0, 0, 0], genesis_validators_root: root(0x55) }
    );
    round_trip_test!(
        test_signing_data_consensus_round_trip,
        CtSigningData,
        SigningData { object_root: root(0x66), domain: root(0x77) }
    );
    round_trip_test!(
        test_attestation_data_consensus_round_trip,
        CtAttestationData,
        sample_attestation_data()
    );
    round_trip_test!(
        test_voluntary_exit_consensus_round_trip,
        CtVoluntaryExit,
        VoluntaryExit { epoch: 100, validator_index: 42 }
    );
    round_trip_test!(
        test_deposit_message_consensus_round_trip,
        CtDepositMessage,
        DepositMessage {
            pubkey: [0xaa; 48],
            withdrawal_credentials: root(0xbb),
            amount: 32_000_000_000,
        }
    );
    round_trip_test!(test_deposit_data_consensus_round_trip, CtDepositData, sample_deposit_data());
    round_trip_test!(
        test_bls_to_execution_change_consensus_round_trip,
        CtBlsToExecutionChange,
        sample_bls_change()
    );
    round_trip_test!(
        test_body_bls_to_execution_change_consensus_round_trip,
        CtBlsToExecutionChange,
        BodyBlsToExecutionChange {
            validator_index: 42,
            from_bls_pubkey: [0xdd; 48],
            to_execution_address: [0xee; 20],
        }
    );
    round_trip_test!(
        test_beacon_block_header_consensus_round_trip,
        CtBeaconBlockHeader,
        sample_header()
    );
    round_trip_test!(
        test_eth1_data_consensus_round_trip,
        CtEth1Data,
        Eth1Data { deposit_root: root(0x10), deposit_count: 4, block_hash: root(0x20) }
    );
    round_trip_test!(
        test_signed_beacon_block_header_consensus_round_trip,
        CtSignedBeaconBlockHeader,
        sample_signed_header()
    );
    round_trip_test!(
        test_proposer_slashing_consensus_round_trip,
        CtProposerSlashing,
        ProposerSlashing {
            signed_header_1: sample_signed_header(),
            signed_header_2: SignedBeaconBlockHeader {
                message: BeaconBlockHeader {
                    slot: 129,
                    proposer_index: 9,
                    parent_root: root(0x01),
                    state_root: root(0x08),
                    body_root: root(0x09),
                },
                signature: [0x47; 96],
            },
        }
    );
    round_trip_test!(
        test_withdrawal_consensus_round_trip,
        CtWithdrawal,
        Withdrawal { index: 5, validator_index: 6, address: [0xab; 20], amount: 1_000_000_000 }
    );
    round_trip_test!(
        test_payload_attestation_data_consensus_round_trip,
        CtPayloadAttestationData,
        PayloadAttestationData {
            beacon_block_root: root(0x11),
            slot: 1,
            payload_present: true,
            blob_data_available: false,
        }
    );
    round_trip_test!(
        test_proposer_preferences_consensus_round_trip,
        CtProposerPreferences,
        ProposerPreferences {
            dependent_root: root(0x33),
            proposal_slot: 32,
            validator_index: 3,
            fee_recipient: [0x44; 20],
            target_gas_limit: 36_000_000,
        }
    );

    #[test]
    fn test_signed_voluntary_exit_consensus_round_trip() {
        assert_try_codec_round_trip::<_, CtSignedVoluntaryExit>(SignedVoluntaryExit {
            message: VoluntaryExit { epoch: 100, validator_index: 42 },
            signature: vec![0xaa; 96],
        });
    }

    #[test]
    fn test_signed_bls_to_execution_change_consensus_round_trip() {
        // The Beacon-API type has no `TreeHash`. Its SSZ twin in `block_body`
        // does. Both must encode like `consensus-types`.
        let message = sample_bls_change();
        let signature = vec![0xff; 96];
        let eth =
            SignedBLSToExecutionChange { message: message.clone(), signature: signature.clone() };
        let consensus = CtSignedBlsToExecutionChange::try_from(eth.clone())
            .expect("sample BLS signature is 96 bytes");
        assert_eq!(SignedBLSToExecutionChange::from(consensus.clone()), eth);
        let body = BodySignedBlsToExecutionChange {
            message: BodyBlsToExecutionChange {
                validator_index: message.validator_index,
                from_bls_pubkey: message.from_bls_pubkey,
                to_execution_address: message.to_execution_address,
            },
            signature: signature.as_slice().try_into().expect("sample signature is 96 bytes"),
        };
        assert_eq!(body.as_ssz_bytes(), consensus.as_ssz_bytes());
        assert_eq!(body.tree_hash_root(), consensus.tree_hash_root());
    }

    #[test]
    fn test_body_signed_bls_to_execution_change_consensus_round_trip() {
        assert_codec_round_trip::<_, CtSignedBlsToExecutionChange>(
            BodySignedBlsToExecutionChange {
                message: BodyBlsToExecutionChange {
                    validator_index: 42,
                    from_bls_pubkey: [0xdd; 48],
                    to_execution_address: [0xee; 20],
                },
                signature: [0xff; 96],
            },
        );
    }

    #[test]
    fn test_deposit_consensus_round_trip() {
        let mut nodes = vec![[0u8; 32]; 33];
        for (i, node) in nodes.iter_mut().enumerate() {
            node[0] = u8::try_from(i).expect("proof index fits in one byte");
            node[31] = 0xab;
        }
        assert_codec_round_trip::<_, CtDeposit>(Deposit {
            proof: FixedVector::new(nodes).expect("deposit proof has 33 nodes"),
            data: sample_deposit_data(),
        });
    }

    #[test]
    fn test_indexed_attestation_electra_consensus_round_trip() {
        assert_codec_round_trip::<_, CtIndexedAttestation<Mainnet>>(sample_indexed(
            vec![3, 9, 12],
            0x44,
        ));
    }

    #[test]
    fn test_attester_slashing_electra_consensus_round_trip() {
        assert_codec_round_trip::<_, CtAttesterSlashing<Mainnet>>(AttesterSlashingElectra {
            attestation_1: sample_indexed(vec![3, 9], 0x44),
            attestation_2: sample_indexed(vec![4, 10], 0x45),
        });
    }

    #[test]
    fn test_payload_attestation_message_consensus_round_trip() {
        let data = PayloadAttestationData {
            beacon_block_root: root(0x11),
            slot: 1,
            payload_present: true,
            blob_data_available: false,
        };
        let signature = vec![0x22; 96];
        let mut expected = 7u64.as_ssz_bytes();
        expected.extend(data.as_ssz_bytes());
        expected.extend_from_slice(&signature);
        assert_try_bytes_and_root::<_, CtPayloadAttestationMessage>(
            PayloadAttestationMessage { validator_index: 7, data, signature },
            &expected,
        );
    }

    #[test]
    fn test_signed_proposer_preferences_consensus_round_trip() {
        let message = ProposerPreferences {
            dependent_root: root(0x33),
            proposal_slot: 32,
            validator_index: 3,
            fee_recipient: [0x44; 20],
            target_gas_limit: 36_000_000,
        };
        let signature = vec![0x5a; 96];
        let mut expected = message.as_ssz_bytes();
        expected.extend_from_slice(&signature);
        assert_try_bytes_and_root::<_, CtSignedProposerPreferences>(
            SignedProposerPreferences { message, signature },
            &expected,
        );
    }

    #[test]
    fn test_signed_voluntary_exit_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSignedVoluntaryExit>(|signature| {
            SignedVoluntaryExit {
                message: VoluntaryExit { epoch: 100, validator_index: 42 },
                signature,
            }
        });
    }

    #[test]
    fn test_signed_bls_to_execution_change_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSignedBlsToExecutionChange>(|signature| {
            SignedBLSToExecutionChange { message: sample_bls_change(), signature }
        });
    }

    #[test]
    fn test_payload_attestation_message_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtPayloadAttestationMessage>(|signature| {
            PayloadAttestationMessage {
                validator_index: 7,
                data: PayloadAttestationData {
                    beacon_block_root: root(0x11),
                    slot: 1,
                    payload_present: true,
                    blob_data_available: false,
                },
                signature,
            }
        });
    }

    #[test]
    fn test_signed_proposer_preferences_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSignedProposerPreferences>(|signature| {
            SignedProposerPreferences {
                message: ProposerPreferences {
                    dependent_root: root(0x33),
                    proposal_slot: 32,
                    validator_index: 3,
                    fee_recipient: [0x44; 20],
                    target_gas_limit: 36_000_000,
                },
                signature,
            }
        });
    }

    fn container_root(leaves: &[tree_hash::Hash256]) -> tree_hash::Hash256 {
        let mut hasher = MerkleHasher::with_leaves(leaves.len());
        for leaf in leaves {
            hasher.write(leaf.as_slice()).expect("leaf fits the container tree");
        }
        hasher.finish().expect("container tree finishes")
    }

    fn ssz_offset_then_fixed(variable: &[u8], fixed: &[u8]) -> Vec<u8> {
        let offset = u32::try_from(4 + fixed.len()).expect("offset fits in u32");
        let mut out = Vec::with_capacity(4 + fixed.len() + variable.len());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(fixed);
        out.extend_from_slice(variable);
        out
    }

    /// EIP-7549 Electra `Attestation` fixture. `index` is 0. The other fields are non-zero.
    /// The same bytes are the known-answer sample in `aggregation.rs`.
    fn sample_electra_attestation() -> ElectraAttestation {
        ElectraAttestation {
            aggregation_bits: vec![0xff; 4],
            data: AttestationData {
                slot: 100,
                index: 0,
                beacon_block_root: [1u8; 32],
                source: Checkpoint { epoch: 3, root: [2u8; 32] },
                target: Checkpoint { epoch: 4, root: [3u8; 32] },
            },
            signature: vec![0xaa; 96],
            committee_bits: vec![0x01; 8],
        }
    }

    fn sample_electra_aggregate() -> ElectraAggregateAndProof {
        ElectraAggregateAndProof {
            aggregator_index: 42,
            aggregate: sample_electra_attestation(),
            selection_proof: vec![0xbb; 96],
        }
    }

    fn sample_sync_message() -> SyncCommitteeMessage {
        SyncCommitteeMessage {
            slot: 100,
            beacon_block_root: [0x11; 32],
            validator_index: 42,
            signature: vec![0xaa; 96],
        }
    }

    fn sample_contribution() -> SyncCommitteeContribution {
        let mut aggregation_bits = vec![0u8; 16];
        aggregation_bits[0] = 0xa5;
        aggregation_bits[7] = 0x3c;
        aggregation_bits[15] = 0x81;
        SyncCommitteeContribution {
            slot: 100,
            beacon_block_root: [0x11; 32],
            subcommittee_index: 3,
            aggregation_bits,
            signature: vec![0xbb; 96],
        }
    }

    fn sample_contribution_and_proof() -> ContributionAndProof {
        ContributionAndProof {
            aggregator_index: 42,
            contribution: sample_contribution(),
            selection_proof: vec![0xcc; 96],
        }
    }

    fn contribution_ssz(value: &SyncCommitteeContribution) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(&value.slot.to_le_bytes());
        out.extend_from_slice(&value.beacon_block_root);
        out.extend_from_slice(&value.subcommittee_index.to_le_bytes());
        out.extend_from_slice(&value.aggregation_bits);
        out.extend_from_slice(&value.signature);
        out
    }

    fn contribution_and_proof_ssz(value: &ContributionAndProof) -> Vec<u8> {
        let mut out = Vec::with_capacity(264);
        out.extend_from_slice(&value.aggregator_index.to_le_bytes());
        out.extend_from_slice(&contribution_ssz(&value.contribution));
        out.extend_from_slice(&value.selection_proof);
        out
    }

    fn sync_message_ssz(value: &SyncCommitteeMessage) -> Vec<u8> {
        let mut out = Vec::with_capacity(144);
        out.extend_from_slice(&value.slot.to_le_bytes());
        out.extend_from_slice(&value.beacon_block_root);
        out.extend_from_slice(&value.validator_index.to_le_bytes());
        out.extend_from_slice(&value.signature);
        out
    }

    fn signature_root(bytes: &[u8]) -> tree_hash::Hash256 {
        let sig: [u8; 96] = bytes.try_into().expect("sample BLS signature is 96 bytes");
        sig.tree_hash_root()
    }

    #[test]
    fn test_electra_attestation_consensus_round_trip() {
        assert_try_codec_round_trip::<_, CtFuluAttestation<Mainnet>>(sample_electra_attestation());
    }

    #[test]
    fn test_electra_aggregate_and_proof_consensus_round_trip() {
        assert_try_codec_round_trip::<_, CtAggregateAndProof<Mainnet>>(sample_electra_aggregate());
    }

    #[test]
    fn test_signed_electra_aggregate_and_proof_consensus_round_trip() {
        let message = sample_electra_aggregate();
        let signature = vec![0xcc; 96];
        let eth = SignedElectraAggregateAndProof {
            message: message.clone(),
            signature: signature.clone(),
        };
        let consensus = CtSignedAggregateAndProof::<Mainnet>::try_from(eth.clone())
            .expect("sample BLS signature is 96 bytes");
        assert_eq!(SignedElectraAggregateAndProof::from(consensus.clone()), eth);
        assert_eq!(
            consensus.as_ssz_bytes(),
            ssz_offset_then_fixed(&message.as_ssz_bytes(), &signature)
        );
        assert_eq!(
            consensus.tree_hash_root(),
            container_root(&[message.tree_hash_root(), signature_root(&signature)])
        );
    }

    #[test]
    fn test_sync_committee_message_consensus_round_trip() {
        let eth = sample_sync_message();
        let consensus = CtSyncCommitteeMessage::try_from(eth.clone())
            .expect("sample BLS signature is 96 bytes");
        assert_eq!(SyncCommitteeMessage::from(consensus.clone()), eth);
        assert_eq!(consensus.as_ssz_bytes(), sync_message_ssz(&eth));
        assert_eq!(
            consensus.tree_hash_root(),
            container_root(&[
                eth.slot.tree_hash_root(),
                eth.beacon_block_root.tree_hash_root(),
                eth.validator_index.tree_hash_root(),
                signature_root(&eth.signature),
            ])
        );
    }

    #[test]
    fn test_sync_committee_contribution_consensus_round_trip() {
        let eth = sample_contribution();
        let consensus = CtSyncCommitteeContribution::<Mainnet>::try_from(eth.clone())
            .expect("sample bits and signature fit the spec");
        assert_eq!(SyncCommitteeContribution::from(consensus.clone()), eth);
        assert_eq!(consensus.as_ssz_bytes(), contribution_ssz(&eth));
        assert_eq!(eth.tree_hash_root(), consensus.tree_hash_root());
    }

    #[test]
    fn test_contribution_and_proof_consensus_round_trip() {
        let eth = sample_contribution_and_proof();
        let consensus = CtContributionAndProof::<Mainnet>::try_from(eth.clone())
            .expect("sample bits and signature fit the spec");
        assert_eq!(ContributionAndProof::from(consensus.clone()), eth);
        assert_eq!(consensus.as_ssz_bytes(), contribution_and_proof_ssz(&eth));
        assert_eq!(eth.tree_hash_root(), consensus.tree_hash_root());
    }

    #[test]
    fn test_signed_contribution_and_proof_consensus_round_trip() {
        let message = sample_contribution_and_proof();
        let signature = vec![0xdd; 96];
        let eth =
            SignedContributionAndProof { message: message.clone(), signature: signature.clone() };
        let consensus = CtSignedContributionAndProof::<Mainnet>::try_from(eth.clone())
            .expect("sample BLS signature is 96 bytes");
        assert_eq!(SignedContributionAndProof::from(consensus.clone()), eth);
        let mut expected = contribution_and_proof_ssz(&message);
        expected.extend_from_slice(&signature);
        assert_eq!(consensus.as_ssz_bytes(), expected);
        assert_eq!(
            consensus.tree_hash_root(),
            container_root(&[message.tree_hash_root(), signature_root(&signature)])
        );
    }

    #[test]
    fn test_sync_aggregator_selection_data_consensus_round_trip() {
        let data = assert_selection_is_consensus(SyncAggregatorSelectionData {
            slot: 100,
            subcommittee_index: 3,
        });
        let mut expected = 100u64.as_ssz_bytes();
        expected.extend(3u64.as_ssz_bytes());
        assert_eq!(data.as_ssz_bytes(), expected);
        let back = SyncAggregatorSelectionData::from_ssz_bytes(&expected)
            .expect("selection data is two u64 fields");
        assert_eq!(back, data);
        assert_eq!(
            data.tree_hash_root(),
            container_root(&[data.slot.tree_hash_root(), data.subcommittee_index.tree_hash_root()])
        );
    }

    fn assert_selection_is_consensus(
        data: consensus_types::common::SyncAggregatorSelectionData,
    ) -> consensus_types::common::SyncAggregatorSelectionData {
        data
    }

    #[test]
    fn test_electra_attestation_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtFuluAttestation<Mainnet>>(|signature| {
            ElectraAttestation { signature, ..sample_electra_attestation() }
        });
    }

    #[test]
    fn test_electra_attestation_rejects_bad_aggregation_bits() {
        let limit = <Mainnet as EthSpec>::MaxValidatorsPerSlot::to_u64();
        for bits in [Vec::new(), vec![0x00], vec![0xff; 16_386]] {
            let eth = ElectraAttestation {
                aggregation_bits: bits.clone(),
                ..sample_electra_attestation()
            };
            let err = CtFuluAttestation::<Mainnet>::try_from(eth).expect_err("bad bitlist");
            assert_eq!(err, ConsensusWireError::BitList { limit, len: bits.len() });
        }
    }

    #[test]
    fn test_electra_attestation_rejects_bad_committee_bits() {
        let expected = <Mainnet as EthSpec>::MaxCommitteesPerSlot::to_usize().div_ceil(8);
        for len in [0usize, 7, 9] {
            let eth = ElectraAttestation {
                committee_bits: vec![0x01; len],
                ..sample_electra_attestation()
            };
            let err = CtFuluAttestation::<Mainnet>::try_from(eth).expect_err("bad bitvector");
            assert_eq!(err, ConsensusWireError::BitVectorLength { expected, len });
        }
    }

    #[test]
    fn test_electra_aggregate_and_proof_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtAggregateAndProof<Mainnet>>(|selection_proof| {
            ElectraAggregateAndProof { selection_proof, ..sample_electra_aggregate() }
        });
    }

    #[test]
    fn test_electra_aggregate_and_proof_rejects_bad_aggregate_bits() {
        let limit = <Mainnet as EthSpec>::MaxValidatorsPerSlot::to_u64();
        let eth = ElectraAggregateAndProof {
            aggregate: ElectraAttestation {
                aggregation_bits: Vec::new(),
                ..sample_electra_attestation()
            },
            ..sample_electra_aggregate()
        };
        let err = CtAggregateAndProof::<Mainnet>::try_from(eth).expect_err("bad bitlist");
        assert_eq!(err, ConsensusWireError::BitList { limit, len: 0 });
    }

    #[test]
    fn test_signed_electra_aggregate_and_proof_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSignedAggregateAndProof<Mainnet>>(|signature| {
            SignedElectraAggregateAndProof { message: sample_electra_aggregate(), signature }
        });
    }

    #[test]
    fn test_sync_committee_message_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSyncCommitteeMessage>(|signature| {
            SyncCommitteeMessage { signature, ..sample_sync_message() }
        });
    }

    #[test]
    fn test_sync_committee_contribution_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSyncCommitteeContribution<Mainnet>>(|signature| {
            SyncCommitteeContribution { signature, ..sample_contribution() }
        });
    }

    #[test]
    fn test_sync_committee_contribution_rejects_bad_aggregation_bits() {
        let expected = <Mainnet as EthSpec>::SyncSubcommitteeSize::to_usize().div_ceil(8);
        for len in [0usize, 15, 17] {
            let eth = SyncCommitteeContribution {
                aggregation_bits: vec![0xa5; len],
                ..sample_contribution()
            };
            let err =
                CtSyncCommitteeContribution::<Mainnet>::try_from(eth).expect_err("bad bitvector");
            assert_eq!(err, ConsensusWireError::BitVectorLength { expected, len });
        }
    }

    #[test]
    fn test_contribution_and_proof_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtContributionAndProof<Mainnet>>(|selection_proof| {
            ContributionAndProof { selection_proof, ..sample_contribution_and_proof() }
        });
    }

    #[test]
    fn test_contribution_and_proof_rejects_bad_aggregation_bits() {
        let expected = <Mainnet as EthSpec>::SyncSubcommitteeSize::to_usize().div_ceil(8);
        let eth = ContributionAndProof {
            contribution: SyncCommitteeContribution {
                aggregation_bits: vec![0xa5; 15],
                ..sample_contribution()
            },
            ..sample_contribution_and_proof()
        };
        let err = CtContributionAndProof::<Mainnet>::try_from(eth).expect_err("bad bitvector");
        assert_eq!(err, ConsensusWireError::BitVectorLength { expected, len: 15 });
    }

    #[test]
    fn test_signed_contribution_and_proof_rejects_bad_signature() {
        assert_rejects_bad_signatures::<_, CtSignedContributionAndProof<Mainnet>>(|signature| {
            SignedContributionAndProof { message: sample_contribution_and_proof(), signature }
        });
    }

    fn one<T, N: Unsigned>(item: T) -> VariableList<T, N> {
        VariableList::new(vec![item]).expect("one sample item fits the spec list")
    }

    fn logs_bloom(first: u8, last: u8) -> FixedVector<u8, crate::block_body::BytesPerLogsBloom> {
        let mut bytes = vec![0u8; 256];
        bytes[0] = first;
        bytes[255] = last;
        FixedVector::new(bytes).expect("logs bloom is 256 bytes")
    }

    fn sample_base_fee() -> Uint256 {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x10;
        bytes[15] = 0x7a;
        bytes[31] = 0x02;
        Uint256(bytes)
    }

    fn sample_sync_aggregate() -> SyncAggregate {
        let mut bits = vec![0u8; 64];
        bits[0] = 0xa5;
        bits[31] = 0x3c;
        bits[63] = 0x81;
        SyncAggregate {
            sync_committee_bits: BitVector::from_ssz_bytes(&bits)
                .expect("sync aggregate bits are 64 bytes"),
            sync_committee_signature: [0x5a; 96],
        }
    }

    fn sample_deposit() -> Deposit {
        let mut nodes = vec![[0u8; 32]; 33];
        for (i, node) in nodes.iter_mut().enumerate() {
            node[0] = u8::try_from(i).expect("proof index fits in one byte");
            node[31] = 0xcd;
        }
        Deposit {
            proof: FixedVector::new(nodes).expect("deposit proof has 33 nodes"),
            data: sample_deposit_data(),
        }
    }

    fn sample_proposer_slashing() -> ProposerSlashing {
        ProposerSlashing {
            signed_header_1: sample_signed_header(),
            signed_header_2: SignedBeaconBlockHeader {
                message: BeaconBlockHeader {
                    slot: 129,
                    proposer_index: 9,
                    parent_root: root(0x01),
                    state_root: root(0x08),
                    body_root: root(0x09),
                },
                signature: [0x47; 96],
            },
        }
    }

    fn sample_attester_slashing() -> AttesterSlashingElectra {
        AttesterSlashingElectra {
            attestation_1: sample_indexed(vec![3, 9], 0x44),
            attestation_2: sample_indexed(vec![4, 10], 0x45),
        }
    }

    fn sample_body_bls_change() -> BodySignedBlsToExecutionChange {
        BodySignedBlsToExecutionChange {
            message: BodyBlsToExecutionChange {
                validator_index: 42,
                from_bls_pubkey: [0xdd; 48],
                to_execution_address: [0xee; 20],
            },
            signature: [0xff; 96],
        }
    }

    fn sample_deposit_request() -> DepositRequest {
        DepositRequest {
            pubkey: [0x11; 48],
            withdrawal_credentials: root(0x22),
            amount: 32_000_000_000,
            signature: [0x33; 96],
            index: 7,
        }
    }

    fn sample_withdrawal_request() -> WithdrawalRequest {
        WithdrawalRequest {
            source_address: [0x44; 20],
            validator_pubkey: [0x55; 48],
            amount: 1_000_000_000,
        }
    }

    fn sample_consolidation_request() -> ConsolidationRequest {
        ConsolidationRequest {
            source_address: [0x66; 20],
            source_pubkey: [0x77; 48],
            target_pubkey: [0x88; 48],
        }
    }

    fn sample_execution_requests() -> ExecutionRequests {
        ExecutionRequests {
            deposits: one(sample_deposit_request()),
            withdrawals: one(sample_withdrawal_request()),
            consolidations: one(sample_consolidation_request()),
        }
    }

    fn sample_execution_payload() -> ExecutionPayload {
        let tx = VariableList::<u8, crate::block_body::MaxBytesPerTransaction>::new(vec![
            0x02, 0xab, 0xcd, 0x11,
        ])
        .expect("sample transaction fits MAX_BYTES_PER_TRANSACTION");
        ExecutionPayload {
            parent_hash: root(0x55),
            fee_recipient: [0x66; 20],
            state_root: root(0x77),
            receipts_root: root(0x88),
            logs_bloom: logs_bloom(0xab, 0xcd),
            prev_randao: root(0x99),
            block_number: 12_345,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000,
            extra_data: VariableList::new(b"rvc-wire".to_vec())
                .expect("sample extra data fits MAX_EXTRA_DATA_BYTES"),
            base_fee_per_gas: sample_base_fee(),
            block_hash: root(0xaa),
            transactions: one(tx),
            withdrawals: one(Withdrawal {
                index: 5,
                validator_index: 6,
                address: [0xab; 20],
                amount: 1_000_000_000,
            }),
            blob_gas_used: 131_072,
            excess_blob_gas: 3_938_176,
        }
    }

    fn sample_execution_payload_header() -> ExecutionPayloadHeader {
        let payload = sample_execution_payload();
        ExecutionPayloadHeader {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            prev_randao: payload.prev_randao,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data,
            base_fee_per_gas: payload.base_fee_per_gas,
            block_hash: payload.block_hash,
            transactions_root: root(0x71),
            withdrawals_root: root(0x72),
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
        }
    }

    fn sample_electra_body() -> BeaconBlockBodyElectra {
        let mut graffiti = [0x42u8; 32];
        graffiti[0] = 0x72;
        graffiti[31] = 0x21;
        BeaconBlockBodyElectra {
            randao_reveal: [0x11; 96],
            eth1_data: Eth1Data {
                deposit_root: root(0x10),
                deposit_count: 4,
                block_hash: root(0x20),
            },
            graffiti,
            proposer_slashings: one(sample_proposer_slashing()),
            attester_slashings: one(sample_attester_slashing()),
            attestations: one(sample_electra_attestation()),
            deposits: one(sample_deposit()),
            voluntary_exits: one(SignedVoluntaryExit {
                message: VoluntaryExit { epoch: 100, validator_index: 42 },
                signature: vec![0xaa; 96],
            }),
            sync_aggregate: sample_sync_aggregate(),
            execution_payload: sample_execution_payload(),
            bls_to_execution_changes: one(sample_body_bls_change()),
            blob_kzg_commitments: one([0xab; 48]),
            execution_requests: sample_execution_requests(),
        }
    }

    round_trip_test!(
        test_deposit_request_consensus_round_trip,
        CtDepositRequest,
        sample_deposit_request()
    );
    round_trip_test!(
        test_withdrawal_request_consensus_round_trip,
        CtWithdrawalRequest,
        sample_withdrawal_request()
    );
    round_trip_test!(
        test_consolidation_request_consensus_round_trip,
        CtConsolidationRequest,
        sample_consolidation_request()
    );

    #[test]
    fn test_sync_aggregate_consensus_round_trip() {
        assert_try_both::<_, CtSyncAggregate<Mainnet>>(sample_sync_aggregate());
    }

    #[test]
    fn test_execution_requests_consensus_round_trip() {
        assert_try_both::<_, CtExecutionRequests<Mainnet>>(sample_execution_requests());
    }

    #[test]
    fn test_execution_payload_consensus_round_trip() {
        assert_try_both::<_, CtExecutionPayload<Mainnet>>(sample_execution_payload());
    }

    #[test]
    fn test_execution_payload_header_consensus_round_trip() {
        assert_try_both::<_, CtExecutionPayloadHeader<Mainnet>>(sample_execution_payload_header());
    }

    #[test]
    fn test_beacon_block_body_electra_consensus_round_trip() {
        assert_try_both::<_, CtBeaconBlockBody<Mainnet>>(sample_electra_body());
    }

    #[test]
    fn test_external_electra_body_consensus_round_trip() {
        assert_try_both::<_, CtBeaconBlockBody<Mainnet>>(
            crate::block_body::external_vector_electra_body(),
        );
    }

    #[test]
    fn test_sync_aggregate_rejects_bad_bits() {
        let expected = <Mainnet as EthSpec>::SyncCommitteeSize::to_usize().div_ceil(8);
        assert_eq!(expected, 64);
        for len in [0usize, 63, 65] {
            let err = bitvector_from_ssz::<crate::block_body::SyncCommitteeSize>(&vec![0xa5; len])
                .expect_err("bad sync aggregate bits");
            assert_eq!(err, ConsensusWireError::BitVectorLength { expected, len });
        }
    }

    #[test]
    fn test_logs_bloom_rejects_bad_width() {
        let limit = <Mainnet as EthSpec>::BytesPerLogsBloom::to_u64();
        for len in [0usize, 255, 257] {
            let err = bounded_vector::<u8, crate::block_body::BytesPerLogsBloom>(vec![0xab; len])
                .expect_err("bad logs bloom");
            assert_eq!(err, ConsensusWireError::VectorLength { limit, len });
        }
    }

    fn reject_over_cap<N: Unsigned>() {
        let len = N::to_usize() + 1;
        let err = bounded_list::<u8, N>(vec![0xab; len]).expect_err("list over the spec cap");
        assert_eq!(err, ConsensusWireError::ListLength { limit: N::to_u64(), len });
    }

    #[test]
    fn test_body_lists_reject_over_cap() {
        use crate::block_body::{
            MaxAttestationsElectra, MaxAttesterSlashingsElectra, MaxBlobCommitmentsPerBlock,
            MaxBlsToExecutionChanges, MaxBytesPerTransaction, MaxConsolidationRequestsPerPayload,
            MaxDepositRequestsPerPayload, MaxDeposits, MaxExtraDataBytes, MaxProposerSlashings,
            MaxTransactionsPerPayload, MaxVoluntaryExits, MaxWithdrawalRequestsPerPayload,
            MaxWithdrawalsPerPayload,
        };
        reject_over_cap::<MaxAttesterSlashingsElectra>();
        reject_over_cap::<MaxConsolidationRequestsPerPayload>();
        reject_over_cap::<MaxAttestationsElectra>();
        reject_over_cap::<MaxProposerSlashings>();
        reject_over_cap::<MaxDeposits>();
        reject_over_cap::<MaxVoluntaryExits>();
        reject_over_cap::<MaxBlsToExecutionChanges>();
        reject_over_cap::<MaxWithdrawalsPerPayload>();
        reject_over_cap::<MaxWithdrawalRequestsPerPayload>();
        reject_over_cap::<MaxExtraDataBytes>();
        reject_over_cap::<MaxBlobCommitmentsPerBlock>();
        reject_over_cap::<MaxDepositRequestsPerPayload>();
        reject_over_cap::<MaxTransactionsPerPayload>();
        assert_eq!(
            MaxBytesPerTransaction::USIZE,
            <Mainnet as EthSpec>::MaxBytesPerTransaction::USIZE
        );
        assert_eq!(MaxBytesPerTransaction::USIZE, 1_073_741_824);
        let short = bounded_list::<u8, MaxBytesPerTransaction>(vec![0x02, 0xab, 0xcd]);
        assert!(short.is_ok(), "a short transaction fits MAX_BYTES_PER_TRANSACTION");
    }

    #[test]
    fn test_electra_body_bounds_match_mainnet() {
        use crate::block_body::{
            BytesPerLogsBloom, MaxAttestationsElectra, MaxAttesterSlashingsElectra,
            MaxBlobCommitmentsPerBlock, MaxBlsToExecutionChanges, MaxBytesPerTransaction,
            MaxConsolidationRequestsPerPayload, MaxDepositRequestsPerPayload, MaxDeposits,
            MaxExtraDataBytes, MaxProposerSlashings, MaxTransactionsPerPayload, MaxVoluntaryExits,
            MaxWithdrawalRequestsPerPayload, MaxWithdrawalsPerPayload, SyncCommitteeSize,
        };
        macro_rules! same {
            ($eth:ty, $ct:ty) => {
                assert_eq!(<$eth as Unsigned>::USIZE, <$ct as Unsigned>::USIZE);
            };
        }
        same!(MaxProposerSlashings, <Mainnet as EthSpec>::MaxProposerSlashings);
        same!(MaxAttesterSlashingsElectra, <Mainnet as EthSpec>::MaxAttesterSlashings);
        same!(MaxAttestationsElectra, <Mainnet as EthSpec>::MaxAttestations);
        same!(MaxDeposits, <Mainnet as EthSpec>::MaxDeposits);
        same!(MaxVoluntaryExits, <Mainnet as EthSpec>::MaxVoluntaryExits);
        same!(MaxBlsToExecutionChanges, <Mainnet as EthSpec>::MaxBlsToExecutionChanges);
        same!(MaxBytesPerTransaction, <Mainnet as EthSpec>::MaxBytesPerTransaction);
        same!(MaxTransactionsPerPayload, <Mainnet as EthSpec>::MaxTransactionsPerPayload);
        same!(BytesPerLogsBloom, <Mainnet as EthSpec>::BytesPerLogsBloom);
        same!(MaxExtraDataBytes, <Mainnet as EthSpec>::MaxExtraDataBytes);
        same!(MaxWithdrawalsPerPayload, <Mainnet as EthSpec>::MaxWithdrawalsPerPayload);
        same!(MaxBlobCommitmentsPerBlock, <Mainnet as EthSpec>::MaxBlobCommitmentsPerBlock);
        same!(MaxDepositRequestsPerPayload, <Mainnet as EthSpec>::MaxDepositRequestsPerPayload);
        same!(
            MaxWithdrawalRequestsPerPayload,
            <Mainnet as EthSpec>::MaxWithdrawalRequestsPerPayload
        );
        same!(
            MaxConsolidationRequestsPerPayload,
            <Mainnet as EthSpec>::MaxConsolidationRequestsPerPayload
        );
        same!(SyncCommitteeSize, <Mainnet as EthSpec>::SyncCommitteeSize);
    }

    #[test]
    fn test_beacon_block_body_electra_rejects_bad_attestation_signature() {
        for len in [0usize, 95, 97] {
            let mut eth = sample_electra_body();
            eth.attestations = one(ElectraAttestation {
                signature: vec![0x11; len],
                ..sample_electra_attestation()
            });
            let err = CtBeaconBlockBody::<Mainnet>::try_from(eth).expect_err("bad signature");
            assert_eq!(err, ConsensusWireError::SignatureLength { len });
        }
    }

    #[test]
    fn test_beacon_block_body_electra_rejects_bad_aggregation_bits() {
        let limit = <Mainnet as EthSpec>::MaxValidatorsPerSlot::to_u64();
        for bits in [Vec::new(), vec![0x00], vec![0xff; 16_386]] {
            let mut eth = sample_electra_body();
            eth.attestations = one(ElectraAttestation {
                aggregation_bits: bits.clone(),
                ..sample_electra_attestation()
            });
            let err = CtBeaconBlockBody::<Mainnet>::try_from(eth).expect_err("bad bitlist");
            assert_eq!(err, ConsensusWireError::BitList { limit, len: bits.len() });
        }
    }

    #[test]
    fn test_beacon_block_body_electra_rejects_bad_committee_bits() {
        let expected = <Mainnet as EthSpec>::MaxCommitteesPerSlot::to_usize().div_ceil(8);
        for len in [0usize, 7, 9] {
            let mut eth = sample_electra_body();
            eth.attestations = one(ElectraAttestation {
                committee_bits: vec![0x01; len],
                ..sample_electra_attestation()
            });
            let err = CtBeaconBlockBody::<Mainnet>::try_from(eth).expect_err("bad bitvector");
            assert_eq!(err, ConsensusWireError::BitVectorLength { expected, len });
        }
    }

    #[test]
    fn test_beacon_block_body_electra_rejects_bad_exit_signature() {
        for len in [0usize, 95, 97] {
            let mut eth = sample_electra_body();
            eth.voluntary_exits = one(SignedVoluntaryExit {
                message: VoluntaryExit { epoch: 100, validator_index: 42 },
                signature: vec![0x11; len],
            });
            let err = CtBeaconBlockBody::<Mainnet>::try_from(eth).expect_err("bad signature");
            assert_eq!(err, ConsensusWireError::SignatureLength { len });
        }
    }
}

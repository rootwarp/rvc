//! `From` / `TryFrom` between Beacon-API containers and `consensus-types`.
//!
//! Beacon-API types stay in this crate because they carry serde. Each adapter
//! copies fields onto the `consensus-types` container with the same SSZ shape.
//! A round trip preserves the SSZ bytes and `hash_tree_root`.
//!
//! Electra attestations, sync-committee containers, and Electra/Fulu blocks are
//! later steps. Pre-Electra and blinded containers have no `consensus-types` twin.

use consensus_types::common::Deposit as CtDeposit;
use consensus_types::common::{
    AttestationData as CtAttestationData, BLSToExecutionChange as CtBlsToExecutionChange,
    BeaconBlockHeader as CtBeaconBlockHeader, Checkpoint as CtCheckpoint,
    DepositData as CtDepositData, DepositMessage as CtDepositMessage, Eth1Data as CtEth1Data,
    Fork as CtFork, ForkData as CtForkData, ProposerSlashing as CtProposerSlashing,
    SignedBLSToExecutionChange as CtSignedBlsToExecutionChange,
    SignedBeaconBlockHeader as CtSignedBeaconBlockHeader,
    SignedVoluntaryExit as CtSignedVoluntaryExit, SigningData as CtSigningData,
    VoluntaryExit as CtVoluntaryExit, Withdrawal as CtWithdrawal,
};
use consensus_types::fulu::{
    AttesterSlashing as CtAttesterSlashing, IndexedAttestation as CtIndexedAttestation,
};
use consensus_types::gloas::{
    PayloadAttestationData as CtPayloadAttestationData,
    PayloadAttestationMessage as CtPayloadAttestationMessage,
    ProposerPreferences as CtProposerPreferences,
    SignedProposerPreferences as CtSignedProposerPreferences,
};
use consensus_types::primitives::{Address, B256};
use consensus_types::Mainnet;
use ssz_types::FixedVector;

use crate::block_body::{
    AttesterSlashingElectra, BlsToExecutionChange as BodyBlsToExecutionChange, Deposit, Eth1Data,
    IndexedAttestationElectra, ProposerSlashing, SignedBeaconBlockHeader,
    SignedBlsToExecutionChange as BodySignedBlsToExecutionChange, Withdrawal,
};
use crate::deposit::{
    BLSToExecutionChange, DepositData, DepositMessage, SignedBLSToExecutionChange,
};
use crate::payload_attestation::{PayloadAttestationData, PayloadAttestationMessage};
use crate::proposer_preferences::{ProposerPreferences, SignedProposerPreferences};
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

fn signature_array(bytes: Vec<u8>) -> Result<[u8; 96], ConsensusWireError> {
    let len = bytes.len();
    bytes.try_into().map_err(|_| ConsensusWireError::SignatureLength { len })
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

#[cfg(test)]
mod tests {
    use super::*;
    use ssz::Encode;
    use ssz_types::VariableList;
    use tree_hash::TreeHash;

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
}

//! `compute_execution_block_hash` (`specs/gloas/p2p-interface.md`).

use crate::new_payload::get_execution_requests_list;
use alloy_primitives::{keccak256, B256, U256};
use alloy_rlp::{encode, encode_list, Header as RlpHeader, EMPTY_STRING_CODE};
use consensus_types::gloas::{ExecutionPayloadEnvelope, Withdrawal};
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use sha2::{Digest, Sha256};

/// The keccak256 of the RLP execution header of `envelope`.
#[must_use]
pub fn compute_execution_block_hash<E: EthSpec>(envelope: &ExecutionPayloadEnvelope<E>) -> Root {
    let payload = &envelope.payload;
    let mut ommers_rlp = Vec::new();
    encode_list::<&[u8], &[u8]>(&[], &mut ommers_rlp);
    let ommers = keccak256(ommers_rlp);
    let transactions: Vec<&[u8]> = payload.transactions.iter().map(AsRef::as_ref).collect();
    let withdrawals: Vec<Vec<u8>> = payload.withdrawals.iter().map(withdrawal_rlp).collect();
    let withdrawals: Vec<&[u8]> = withdrawals.iter().map(Vec::as_slice).collect();
    let mut request_hashes = Vec::new();
    for request in get_execution_requests_list(&envelope.execution_requests) {
        request_hashes.extend_from_slice(&Sha256::digest(&request));
    }
    let header = Header {
        parent_hash: payload.parent_hash,
        ommers_hash: ommers,
        fee_recipient: payload.fee_recipient,
        state_root: payload.state_root,
        transactions_root: ordered_trie_root(&transactions),
        receipts_root: payload.receipts_root,
        logs_bloom: payload.logs_bloom.as_ref(),
        block_number: payload.block_number,
        gas_limit: payload.gas_limit,
        gas_used: payload.gas_used,
        timestamp: payload.timestamp,
        extra_data: payload.extra_data.as_ref(),
        prev_randao: payload.prev_randao,
        base_fee_per_gas: payload.base_fee_per_gas,
        withdrawals_root: ordered_trie_root(&withdrawals),
        blob_gas_used: payload.blob_gas_used,
        excess_blob_gas: payload.excess_blob_gas,
        parent_beacon_block_root: envelope.parent_beacon_block_root,
        requests_hash: B256::from_slice(&Sha256::digest(&request_hashes)),
        block_access_list_hash: keccak256(payload.block_access_list.as_ref()),
        slot_number: payload.slot_number,
    };
    Root::from(keccak256(header.rlp()))
}

/// Whether `payload.block_hash` is the hash of this envelope.
#[must_use]
pub fn payload_block_hash_holds<E: EthSpec>(envelope: &ExecutionPayloadEnvelope<E>) -> bool {
    envelope.payload.block_hash == compute_execution_block_hash(envelope)
}

struct Header<'a> {
    parent_hash: B256,
    ommers_hash: B256,
    fee_recipient: consensus_types::primitives::Address,
    state_root: B256,
    transactions_root: B256,
    receipts_root: B256,
    logs_bloom: &'a [u8],
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: &'a [u8],
    prev_randao: B256,
    base_fee_per_gas: U256,
    withdrawals_root: B256,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    parent_beacon_block_root: Root,
    requests_hash: B256,
    block_access_list_hash: B256,
    slot_number: u64,
}

impl Header<'_> {
    fn rlp(&self) -> Vec<u8> {
        rlp_list(&[
            encode(self.parent_hash.as_slice()),
            encode(self.ommers_hash.as_slice()),
            encode(self.fee_recipient.as_slice()),
            encode(self.state_root.as_slice()),
            encode(self.transactions_root.as_slice()),
            encode(self.receipts_root.as_slice()),
            encode(self.logs_bloom),
            encode(0u8),
            encode(self.block_number),
            encode(self.gas_limit),
            encode(self.gas_used),
            encode(self.timestamp),
            encode(self.extra_data),
            encode(self.prev_randao.as_slice()),
            encode(&[0u8; 8][..]),
            rlp_u256(self.base_fee_per_gas),
            encode(self.withdrawals_root.as_slice()),
            encode(self.blob_gas_used),
            encode(self.excess_blob_gas),
            encode(self.parent_beacon_block_root.as_slice()),
            encode(self.requests_hash.as_slice()),
            encode(self.block_access_list_hash.as_slice()),
            encode(self.slot_number),
        ])
    }
}

fn withdrawal_rlp(withdrawal: &Withdrawal) -> Vec<u8> {
    rlp_list(&[
        encode(withdrawal.index),
        encode(withdrawal.validator_index),
        encode(withdrawal.address.as_slice()),
        encode(withdrawal.amount),
    ])
}

fn rlp_u256(value: U256) -> Vec<u8> {
    let bytes = value.to_be_bytes::<32>();
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(32);
    encode(&bytes[start..])
}

/// One RLP list whose items are already encoded.
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    RlpHeader { list: true, payload_length: payload }.encode(&mut out);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// The root of the trie that maps `rlp(index)` to each value.
fn ordered_trie_root(values: &[&[u8]]) -> B256 {
    if values.is_empty() {
        return keccak256([EMPTY_STRING_CODE]);
    }
    let items: Vec<(Vec<u8>, &[u8])> = values
        .iter()
        .enumerate()
        .map(|(index, value)| (nibbles(&encode(index as u64)), *value))
        .collect();
    keccak256(node_rlp(&items))
}

fn nibbles(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect()
}

fn node_rlp(items: &[(Vec<u8>, &[u8])]) -> Vec<u8> {
    if items.len() == 1 {
        return leaf_rlp(&items[0].0, items[0].1);
    }
    let shared = shared_prefix(items);
    if shared > 0 {
        let rest: Vec<(Vec<u8>, &[u8])> =
            items.iter().map(|(path, item)| (path[shared..].to_vec(), *item)).collect();
        return extension_rlp(&items[0].0[..shared], &node_rlp(&rest));
    }
    let mut children: [Vec<(Vec<u8>, &[u8])>; 16] = Default::default();
    let mut value = None;
    for (path, item) in items {
        if path.is_empty() {
            value = Some(*item);
        } else {
            children[path[0] as usize].push((path[1..].to_vec(), *item));
        }
    }
    let mut branch: Vec<Vec<u8>> =
        children
            .iter()
            .map(|child| {
                if child.is_empty() {
                    vec![EMPTY_STRING_CODE]
                } else {
                    node_ref(&node_rlp(child))
                }
            })
            .collect();
    branch.push(encode(value.unwrap_or(&[])));
    rlp_list(&branch)
}

fn shared_prefix(items: &[(Vec<u8>, &[u8])]) -> usize {
    let first = &items[0].0;
    let mut n = 0;
    while n < first.len() && items.iter().all(|(path, _)| path.get(n) == first.get(n)) {
        n += 1;
    }
    n
}

fn leaf_rlp(path: &[u8], value: &[u8]) -> Vec<u8> {
    rlp_list(&[encode(compact(path, true).as_slice()), encode(value)])
}

fn extension_rlp(path: &[u8], child: &[u8]) -> Vec<u8> {
    rlp_list(&[encode(compact(path, false).as_slice()), node_ref(child)])
}

fn node_ref(rlp: &[u8]) -> Vec<u8> {
    if rlp.len() < 32 {
        rlp.to_vec()
    } else {
        encode(keccak256(rlp).as_slice())
    }
}

fn compact(path: &[u8], leaf: bool) -> Vec<u8> {
    let odd = path.len() % 2 == 1;
    let flag = (if leaf { 2 } else { 0 }) + u8::from(odd);
    let mut out = Vec::with_capacity(1 + path.len().div_ceil(2));
    if odd {
        out.push((flag << 4) | path[0]);
        for pair in path[1..].chunks(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    } else {
        out.push(flag << 4);
        for pair in path.chunks(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::gloas::{ExecutionPayload, SignedExecutionPayloadEnvelope};
    use consensus_types::Minimal;

    fn envelope() -> SignedExecutionPayloadEnvelope<Minimal> {
        SignedExecutionPayloadEnvelope {
            message: consensus_types::gloas::ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: Root::repeat_byte(7),
                    fee_recipient: Default::default(),
                    state_root: Root::repeat_byte(9),
                    receipts_root: Root::repeat_byte(10),
                    logs_bloom: Default::default(),
                    prev_randao: Root::repeat_byte(11),
                    block_number: 12,
                    gas_limit: 13,
                    gas_used: 14,
                    timestamp: 15,
                    extra_data: Default::default(),
                    base_fee_per_gas: U256::from(16),
                    block_hash: Root::ZERO,
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 18,
                    excess_blob_gas: 19,
                    block_access_list: vec![0xc0].try_into().expect("empty list"),
                    slot_number: 21,
                },
                execution_requests: consensus_types::gloas::ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                    builder_deposits: Default::default(),
                    builder_exits: Default::default(),
                },
                builder_index: 1,
                beacon_block_root: Root::repeat_byte(0x54),
                parent_beacon_block_root: Root::repeat_byte(0x55),
            },
            signature: [0; 96],
        }
    }

    #[test]
    fn a_changed_payload_field_changes_the_execution_block_hash() {
        let base = envelope();
        let empty = "e966b6cfbff0f377bf1e05a653c304d10b3d1c49fc3c7db43cd2740e9d009221";
        assert_eq!(compute_execution_block_hash(&base.message), Root::from_slice(&hex(empty)));
        let mut with_tx = base;
        with_tx.message.payload.transactions =
            vec![vec![0xbe, 0xef].try_into().expect("tx")].try_into().expect("one transaction");
        let one = "c89f82d416090c02ef610d14e6a23406b307c55c700ae0d77fceb4f64a8a7b3d";
        assert_eq!(compute_execution_block_hash(&with_tx.message), Root::from_slice(&hex(one)));
    }

    #[test]
    fn execution_block_hash_matches_the_spec_for_130_and_300_transactions() {
        for (n, want) in [
            (130usize, "cd044140ad2ef845835af0c266eae11b21d01fdb7fd170fff437b65672e2360c"),
            (300, "89f2c7c5155f9a3f94419c5a2a6fc40a3dce48f88065b94ac79a34c4a4754b41"),
        ] {
            let mut env = envelope();
            env.message.payload.transactions = (0..n)
                .map(|i| vec![i as u8].try_into().expect("tx"))
                .collect::<Vec<_>>()
                .try_into()
                .expect("transaction list");
            assert_eq!(compute_execution_block_hash(&env.message), Root::from_slice(&hex(want)));
        }
    }

    fn hex(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, chunk) in text.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(std::str::from_utf8(chunk).expect("hex"), 16).expect("hex");
        }
        out
    }
}

//! Generated KAT constants. Do not edit by hand.
//!
//! Regenerate with `make spec-kat`.
//!
//! # Provenance
//!
//! provenance-source: ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0
//! provenance-generated: id=duty-signing-roots sha256=af1341ee5af1febbe77f9edc7b381dd89a798e183b4696bc001095fd29349c6a
//! provenance-generated: id=gloas-signing-roots sha256=946530f68c5f73acc645bba6397ce1102869d0c6c3a8edb5392a51f7cbc26847
//! provenance-generated: id=progressive sha256=af96bc7dcab81b76427d50bec50944ec72eda3d33ce8426bf8569acebc6bd97f
//! provenance-generated: id=signing-roots sha256=5ce74ca84a46a56d067328d479d930fd2b98a8b5617a6f41c498962f20e92dd9
//! provenance-generator: gen-spec-kat 1.0.0-rc.1
//! provenance-date: 2027-01-02
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/mainnet/altair/ssz_static/ContributionAndProof/ssz_random/case_0/roots.yaml sha256:96d2e75a2e9bef7569c3c45246f62068695c6286cabaf701c57343e3918601d4
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/mainnet/altair/ssz_static/ContributionAndProof/ssz_random/case_0/serialized.ssz_snappy sha256:791beefd95babde94f934d07a2bb65a63cf9941783ac83d6e1054a3c49f180de
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/mainnet/altair/ssz_static/SyncCommitteeContribution/ssz_random/case_0/roots.yaml sha256:ad56165952629af0eae8f06f29a8e60b7e1183a3aa4b4cb1ce5a150834d5870b
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/mainnet/altair/ssz_static/SyncCommitteeContribution/ssz_random/case_0/serialized.ssz_snappy sha256:d56f1acd77c4479ab57d6e6180f9f43c3743c4d11c4653eaf08f2fd52d62fac6
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/minimal/electra/ssz_static/AttestationData/ssz_random/case_0/roots.yaml sha256:4fd39bfafadb40d3fca6a6b77e712d1535a0df2fee7ed2d58607cb518a655c22
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/minimal/electra/ssz_static/AttestationData/ssz_random/case_0/serialized.ssz_snappy sha256:cac01c86ff78e57ad395c9e3bf0d0dfbb3dd41640a009b2a0cb8dc95509b3b51
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/minimal/electra/ssz_static/AttestationData/ssz_random/case_1/roots.yaml sha256:64150d0e41e95c1a47bf3e67cc36ff1cfb48077e05d6e3ed3e18f814d85a0a72
//! provenance-input: crates/vc/rvc-spec-vectors/tests/fixtures/tests/minimal/electra/ssz_static/AttestationData/ssz_random/case_1/serialized.ssz_snappy sha256:b9db39ec6d2d1add2c11d9ee7c24e98fd88ee3db80c81a0b2417416fabb2f608
//! provenance-input: crates/vc/rvc-spec-vectors/vectors-generated/duty-signing-roots/signing_roots.yaml sha256:af1341ee5af1febbe77f9edc7b381dd89a798e183b4696bc001095fd29349c6a
//! provenance-input: crates/vc/rvc-spec-vectors/vectors-generated/gloas-signing-roots/signing_roots.yaml sha256:946530f68c5f73acc645bba6397ce1102869d0c6c3a8edb5392a51f7cbc26847
//! provenance-input: crates/vc/rvc-spec-vectors/vectors-generated/progressive/roots.yaml sha256:af96bc7dcab81b76427d50bec50944ec72eda3d33ce8426bf8569acebc6bd97f
//! provenance-input: crates/vc/rvc-spec-vectors/vectors-generated/signing-roots/signing_roots.yaml sha256:5ce74ca84a46a56d067328d479d930fd2b98a8b5617a6f41c498962f20e92dd9

/// Chunk counts from eth-ssz-specs `PROGRESSIVE_CHUNK_COUNTS` (issue 3.4a).
pub const SPEC_PROGRESSIVE_CHUNK_COUNTS: &[u32] = &[0, 1, 2, 4, 5, 6, 20, 21, 22, 84, 85, 86];

/// Active-field widths 3 / 4 / 13 (`IndexedAttestation` / `Attestation` / `BeaconBlockBody`).
pub const SPEC_PROGRESSIVE_ACTIVE_FIELD_WIDTHS: &[u32] = &[3, 4, 13];

/// `merkleize_progressive(chunk_run(0))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_0: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// `merkleize_progressive(chunk_run(1))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_1: &str =
    "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b";

/// `merkleize_progressive(chunk_run(2))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_2: &str =
    "cbd303e5b8ec95313f26a5908018b8114204aa35da3495cb5345a5d63fbcdc93";

/// `merkleize_progressive(chunk_run(4))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_4: &str =
    "b6cc9321ddadacebe6ea0232c10c68e00ed56b9032a06d80c22f3473833712e7";

/// `merkleize_progressive(chunk_run(5))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_5: &str =
    "49da5771be3bb66f84aeac2708de1d8667a4396362e080856faa1693f09b1d33";

/// `merkleize_progressive(chunk_run(6))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_6: &str =
    "d4e207b97c3a912b88df1466114d9a2f3b8d0c69c4ba683b07c3644b2cee10b2";

/// `merkleize_progressive(chunk_run(20))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_20: &str =
    "3af019339b7a3f665a096164a1c44c325fa272273c2a064e4b46678344bd96d1";

/// `merkleize_progressive(chunk_run(21))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_21: &str =
    "982138488f5a75df3bbd61397e08842bb8f915908551a3d30b2c25151122c1eb";

/// `merkleize_progressive(chunk_run(22))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_22: &str =
    "fd8939fecc677b5f76af2ff944e08f595ca98f8cfb53adaae45fe1eeab39de09";

/// `merkleize_progressive(chunk_run(84))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_84: &str =
    "29811ee7f965278e000724de2c913608d496ec681bfe021b33ab0e056dde5570";

/// `merkleize_progressive(chunk_run(85))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_85: &str =
    "b23cae180f07aa934431bebca266d3ba885c31f154c212ba6313b0f0df263a37";

/// `merkleize_progressive(chunk_run(86))` from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_CHUNKS_86: &str =
    "a04012b6cb7e2d2d523ed6cf04c6f3066787618f3ec605d6aea1818d1223c483";

/// `(chunk_count, root_hex)` pairs, same order as [`SPEC_PROGRESSIVE_CHUNK_COUNTS`].
pub const SPEC_PROGRESSIVE_CHUNK_ROOTS: &[(u32, &str)] = &[
    (0, SPEC_PROGRESSIVE_CHUNKS_0),
    (1, SPEC_PROGRESSIVE_CHUNKS_1),
    (2, SPEC_PROGRESSIVE_CHUNKS_2),
    (4, SPEC_PROGRESSIVE_CHUNKS_4),
    (5, SPEC_PROGRESSIVE_CHUNKS_5),
    (6, SPEC_PROGRESSIVE_CHUNKS_6),
    (20, SPEC_PROGRESSIVE_CHUNKS_20),
    (21, SPEC_PROGRESSIVE_CHUNKS_21),
    (22, SPEC_PROGRESSIVE_CHUNKS_22),
    (84, SPEC_PROGRESSIVE_CHUNKS_84),
    (85, SPEC_PROGRESSIVE_CHUNKS_85),
    (86, SPEC_PROGRESSIVE_CHUNKS_86),
];

/// `mix_in_active_fields(sample_root, all_ones)` at width 3 from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_ACTIVE_FIELDS_3_ALL_ONES: &str =
    "e9a4dd72e27eca97b09690d892491e7cbbe3bd0fe3c3f130ac8b0789ae2c8d06";

/// `mix_in_active_fields(sample_root, sparse_bit0_clear)` at width 3 from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_ACTIVE_FIELDS_3_SPARSE_BIT0_CLEAR: &str =
    "f8245c2557161e6000612609ef8e5c5d7c91b5d7b154a5248ddf0a5503b7f807";

/// `mix_in_active_fields(sample_root, all_ones)` at width 4 from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_ACTIVE_FIELDS_4_ALL_ONES: &str =
    "979199afaecaba0a1c484ea3c04e69e791d21af4b5980103e6f48d2df65567c9";

/// `mix_in_active_fields(sample_root, sparse_bit0_clear)` at width 4 from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_ACTIVE_FIELDS_4_SPARSE_BIT0_CLEAR: &str =
    "ad2a3dcb0c01109eb2ea9493f13f6bdfea5f2c58b07f7e8af959052ecdfac083";

/// `mix_in_active_fields(sample_root, all_ones)` at width 13 from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_ACTIVE_FIELDS_13_ALL_ONES: &str =
    "e6abf04155618946e7c68b3ec7a30627a0a441405bdf7c2b683312c1be1a642f";

/// `mix_in_active_fields(sample_root, sparse_bit0_clear)` at width 13 from the 3.4b pyspec artifact.
pub const SPEC_PROGRESSIVE_ACTIVE_FIELDS_13_SPARSE_BIT0_CLEAR: &str =
    "6a67e5570442f21c98371e8df23c484025d8a9d465c90b3e72209e7cc5fb89ce";

/// `(width, pattern, root_hex)` pairs for widths 3 / 4 / 13 (all-ones + bit-0-clear sparse).
pub const SPEC_PROGRESSIVE_ACTIVE_FIELD_ROOTS: &[(u32, &str, &str)] = &[
    (3, "all_ones", SPEC_PROGRESSIVE_ACTIVE_FIELDS_3_ALL_ONES),
    (3, "sparse_bit0_clear", SPEC_PROGRESSIVE_ACTIVE_FIELDS_3_SPARSE_BIT0_CLEAR),
    (4, "all_ones", SPEC_PROGRESSIVE_ACTIVE_FIELDS_4_ALL_ONES),
    (4, "sparse_bit0_clear", SPEC_PROGRESSIVE_ACTIVE_FIELDS_4_SPARSE_BIT0_CLEAR),
    (13, "all_ones", SPEC_PROGRESSIVE_ACTIVE_FIELDS_13_ALL_ONES),
    (13, "sparse_bit0_clear", SPEC_PROGRESSIVE_ACTIVE_FIELDS_13_SPARSE_BIT0_CLEAR),
];

/// PayloadAttestationData hash tree root from 4.0 pyspec signing-roots artifact.
pub const SPEC_GLOAS_PAYLOADATTESTATIONDATA_ROOT: &str =
    "e03211fd0eb67b3042c3a42bf70a92f8d782e27a913be1db6a50d9f7d74c4cab";

/// PayloadAttestationMessage hash tree root from 4.0 pyspec signing-roots artifact.
pub const SPEC_GLOAS_PAYLOADATTESTATIONMESSAGE_ROOT: &str =
    "91ff2e57c1d0f5c85614d8dc315a80f7620db016797576afd49e95f8ca98d7a4";

/// ProposerPreferences hash tree root from 4.0 pyspec signing-roots artifact.
pub const SPEC_GLOAS_PROPOSERPREFERENCES_ROOT: &str =
    "655562e907de72391c5313b1dc03490d47774d84655aae26de5929d0bd1fa1b9";

/// PayloadAttestationData signing root copied from the 4.0 pyspec artifact.
pub const KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT: &str =
    "fe0a6740a1b866580397fa5bb3467da40a74caf78a6c052ba1473054d2cb22b4";

/// ProposerPreferences signing root copied from the 4.0 pyspec artifact.
pub const KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT: &str =
    "850f7bd0d76cf6c1bdef307d46936af098ff2f94cb5dd163db2757c02bffa185";

/// Official root of mainnet altair `ssz_static` `SyncCommitteeContribution` ssz_random/case_0 (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const SPEC_SYNC_COMMITTEE_CONTRIBUTION_ROOT: &str =
    "df5a4e325508a92ff72cc7ee27960f758bdb9cc46576214fa3bf35e9af29455b";

/// Decoded SSZ of mainnet altair `ssz_static` `SyncCommitteeContribution` ssz_random/case_0 (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const SPEC_SYNC_COMMITTEE_CONTRIBUTION_SSZ: &str = concat!(
    "0f330065d78a29e72399afcb504b40efa28479b4e078e6fc3c593a8e07233ab8",
    "92089ff8d2486dbc04ce93a3410073452d0359c11296166b89ed67fc709ac6c0",
    "b366edef98e54880bfda54df69c59258b9b491069e05c134f7617d178e2e4654",
    "d1d171c0af1cb614a70ea625939747b333ab58af56ca46ea7f92b515aa2bff11",
    "037fe5704c38b4daeabd603be08456160d7e50fa88807e50b67ecfec48bfdc99",
);

/// Official root of mainnet altair `ssz_static` `ContributionAndProof` ssz_random/case_0 (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const SPEC_CONTRIBUTION_AND_PROOF_ROOT: &str =
    "c7335a01325689846b61af9ab628cfe907594ad8054ce499fdff0dfdc34ea4fb";

/// Decoded SSZ of mainnet altair `ssz_static` `ContributionAndProof` ssz_random/case_0 (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const SPEC_CONTRIBUTION_AND_PROOF_SSZ: &str = concat!(
    "15ca4038da7e24a69c11d455f54e410df42457ccb150fafb547828d568e4f116",
    "05932e0ec516649a3d6a007910b0771d210a7de182400f091bdfe93a35c5a12e",
    "268fcfd2ac654d45206a1f2d9b5ec5c48743b21e09a5cf7fc3f96bd96edee8e9",
    "f33ef1fa7a6565a21ff9038025b98dbb6d80818e15e7a7c0977c59cda0570a02",
    "0b30c333367588aae9dabaa45d25567a693865cd99469e03fdff5fa656329199",
    "bdb7182a48ea0ee7cde0ba9e4425ea9cae73a041130ae60337ec4ab525e2dc08",
    "4af3c1476eba89e24d501443932263abd4818f1a16ea31c967aab05d9954184f",
    "13995fb436683dc834808680cfb1a5f446501af7fdda5498f0e618745e56acbd",
    "bf8054dbc880f86e",
);

/// AggregateAndProof signing root from `scripts/gen_signing_roots.py --duty-roots` (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const KAT_DUTY_AGGREGATE_AND_PROOF_SIGNING_ROOT: &str =
    "2a393f13128f2efe55ad928bbaa646cadc454c7ee69b8b9460fe494273675fd5";

/// SyncCommitteeMessage signing root from `scripts/gen_signing_roots.py --duty-roots` (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const KAT_DUTY_SYNC_COMMITTEE_MESSAGE_SIGNING_ROOT: &str =
    "49d84d5a5709bbb68f7ce975ba13363f33ddfb2c95ce0ec72d8bc6ef1476b154";

/// ContributionAndProof signing root from `scripts/gen_signing_roots.py --duty-roots` (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const KAT_DUTY_CONTRIBUTION_AND_PROOF_SIGNING_ROOT: &str =
    "eeaab43a040cc725098c92d34b2108bb75c94bf75e73a53d481c7ad2b505b99c";

/// BeaconBlock signing root from `scripts/gen_signing_roots.py --duty-roots` (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const KAT_DUTY_BLOCK_SIGNING_ROOT: &str =
    "b17bcecd4a6c7ab2cb4fa155a42ff0e53c8bacd0ce5038a18cb3bee7f0934f43";

/// RandaoReveal signing root from `scripts/gen_signing_roots.py --duty-roots` (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const KAT_DUTY_RANDAO_REVEAL_SIGNING_ROOT: &str =
    "46a8356f2fdc61f589e7221abc7d49d00862ad48c24411b0220a6ffdfe5e7f93";

/// SyncAggregatorSelectionData signing root from `scripts/gen_signing_roots.py --duty-roots` (ethereum/consensus-specs@v1.7.0-beta.4 ethereum/ssz-specs@v0.1.0).
pub const KAT_DUTY_SYNC_SELECTION_SIGNING_ROOT: &str =
    "ebceab88be2923b2153e01b1f11edd41fb3dc8ba2846c711f43d5a3ac204c9c2";

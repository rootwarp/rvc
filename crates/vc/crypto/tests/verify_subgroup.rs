//! Verification rejects points that decode but are not valid BLS inputs.
//!
//! The bytes are the ethereum `bls12-381-tests` v0.1.2 cases
//! `deserialization_G1/deserialization_fails_not_in_G1`,
//! `deserialization_G2/deserialization_fails_not_in_G2`, and the compressed
//! identity points (`deserialization_*_infinity_with_true_b_flag`).
//! `PublicKey::from_bytes` and `Signature::from_bytes` still accept those
//! points. `verify` and `verify_aggregate` must reject them.

use rvc_crypto::{BlsError, PublicKey, SecretKey, Signature};

/// EIP-2335 keystore example secret. A known in-subgroup key.
const SECRET_HEX: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

/// Second in-range scalar, distinct from [`SECRET_HEX`].
const SECOND_SECRET_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000001";

const MESSAGE: &[u8] = b"rvc-crypto subgroup check";

/// On the curve, outside the prime-order subgroup. `from_bytes` accepts it.
const NON_SUBGROUP_PUBLIC_KEY: &str =
    "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
     0123456789abcdef0123456789abcdef";

/// On the curve, outside the prime-order subgroup. `from_bytes` accepts it.
const NON_SUBGROUP_SIGNATURE: &str =
    "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
     0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
     0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn secret_key(hex_key: &str) -> SecretKey {
    let bytes = hex::decode(hex_key).expect("hex");
    SecretKey::from_bytes(&bytes).expect("in-range secret")
}

fn honest_signature() -> Signature {
    secret_key(SECRET_HEX).sign(MESSAGE)
}

fn honest_public_key() -> PublicKey {
    secret_key(SECRET_HEX).public_key()
}

fn second_public_key() -> PublicKey {
    secret_key(SECOND_SECRET_HEX).public_key()
}

fn decode_public_key(bytes: &[u8]) -> PublicKey {
    let decoded = PublicKey::from_bytes(bytes);
    assert!(decoded.is_ok(), "from_bytes still decodes this public key: {decoded:?}");
    decoded.unwrap()
}

fn decode_signature(bytes: &[u8]) -> Signature {
    let decoded = Signature::from_bytes(bytes);
    assert!(decoded.is_ok(), "from_bytes still decodes this signature: {decoded:?}");
    decoded.unwrap()
}

fn identity_public_key() -> PublicKey {
    let mut bytes = [0u8; 48];
    bytes[0] = 0xc0;
    decode_public_key(&bytes)
}

fn identity_signature() -> Signature {
    let mut bytes = [0u8; 96];
    bytes[0] = 0xc0;
    decode_signature(&bytes)
}

fn point_from_hex(hex_point: &str) -> Vec<u8> {
    hex::decode(hex_point).expect("hex")
}

fn assert_invalid_public_key(err: &BlsError) {
    assert!(
        matches!(err, BlsError::InvalidPublicKey(msg) if msg == "invalid public key bytes"),
        "expected InvalidPublicKey(\"invalid public key bytes\"), got {err}"
    );
}

fn assert_invalid_signature(err: &BlsError) {
    assert!(
        matches!(err, BlsError::InvalidSignature(msg) if msg == "invalid signature bytes"),
        "expected InvalidSignature(\"invalid signature bytes\"), got {err}"
    );
}

fn assert_verification_failed(err: &BlsError) {
    assert!(
        matches!(err, BlsError::SignatureVerificationFailed),
        "expected SignatureVerificationFailed, got {err}"
    );
}

fn assert_rejected(result: Result<(), BlsError>, check: fn(&BlsError)) {
    assert!(result.is_err(), "verification accepted a point that must be rejected");
    if let Err(err) = result {
        check(&err);
    }
}

#[test]
fn test_verify_rejects_non_subgroup_public_key() {
    let bytes = point_from_hex(NON_SUBGROUP_PUBLIC_KEY);
    let public_key = decode_public_key(&bytes);
    assert_rejected(honest_signature().verify(&public_key, MESSAGE), assert_invalid_public_key);
}

#[test]
fn test_verify_rejects_identity_public_key() {
    assert_rejected(
        honest_signature().verify(&identity_public_key(), MESSAGE),
        assert_invalid_public_key,
    );
}

#[test]
fn test_verify_rejects_non_subgroup_signature() {
    let bytes = point_from_hex(NON_SUBGROUP_SIGNATURE);
    let signature = decode_signature(&bytes);
    assert_rejected(signature.verify(&honest_public_key(), MESSAGE), assert_invalid_signature);
}

#[test]
fn test_verify_rejects_identity_signature() {
    // The identity is a valid signature encoding. The pairing rejects it.
    assert_rejected(
        identity_signature().verify(&honest_public_key(), MESSAGE),
        assert_verification_failed,
    );
}

#[test]
fn test_verify_aggregate_rejects_non_subgroup_public_key() {
    let bytes = point_from_hex(NON_SUBGROUP_PUBLIC_KEY);
    let bad = decode_public_key(&bytes);
    let honest = honest_public_key();
    assert_rejected(
        honest_signature().verify_aggregate(&[&honest, &bad], MESSAGE),
        assert_invalid_public_key,
    );
}

#[test]
fn test_verify_aggregate_rejects_identity_public_key() {
    let honest = second_public_key();
    let identity = identity_public_key();
    assert_rejected(
        honest_signature().verify_aggregate(&[&honest, &identity], MESSAGE),
        assert_invalid_public_key,
    );
}

#[test]
fn test_verify_aggregate_rejects_non_subgroup_signature() {
    let bytes = point_from_hex(NON_SUBGROUP_SIGNATURE);
    let signature = decode_signature(&bytes);
    let first = honest_public_key();
    let second = second_public_key();
    assert_rejected(
        signature.verify_aggregate(&[&first, &second], MESSAGE),
        assert_invalid_signature,
    );
}

#[test]
fn test_verify_aggregate_rejects_identity_signature() {
    // The identity is a valid signature encoding. The pairing rejects it.
    let first = honest_public_key();
    let second = second_public_key();
    assert_rejected(
        identity_signature().verify_aggregate(&[&first, &second], MESSAGE),
        assert_verification_failed,
    );
}

#[test]
fn test_verify_aggregate_rejects_empty_public_keys() {
    let result = honest_signature().verify_aggregate(&[], MESSAGE);
    assert!(result.is_err(), "empty public key list was accepted");
    let err = result.unwrap_err();
    assert!(
        matches!(
            &err,
            BlsError::InvalidPublicKey(msg) if msg == "cannot verify with empty public key list"
        ),
        "expected the empty public key error, got {err}"
    );
}

use std::fmt;
use std::hash::{Hash, Hasher};

use blst::min_pk::{
    AggregateSignature, PublicKey as BlstPublicKey, SecretKey as BlstSecretKey,
    Signature as BlstSignature,
};
use rand::RngCore;
use zeroize::Zeroizing;

use super::error::BlsError;

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

pub const PUBLIC_KEY_BYTES_LEN: usize = 48;
pub const SECRET_KEY_BYTES_LEN: usize = 32;
pub const SIGNATURE_BYTES_LEN: usize = 96;

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(BlstPublicKey);

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlsError> {
        BlstPublicKey::from_bytes(bytes)
            .map(PublicKey)
            .map_err(|_| BlsError::InvalidPublicKey("invalid public key bytes".to_string()))
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_BYTES_LEN] {
        self.0.to_bytes()
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self)
    }
}

impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bytes().hash(state);
    }
}

/// BLS secret key wrapper.
///
/// The inner `blst::SecretKey` implements `Zeroize + ZeroizeOnDrop` via
/// `#[zeroize(drop)]` (blst >= 0.3.11, current: 0.3.16). Key material
/// is automatically zeroized when this struct is dropped.
pub struct SecretKey {
    inner: BlstSecretKey,
}

impl SecretKey {
    pub fn generate() -> Self {
        let mut ikm = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(ikm.as_mut());

        let inner = BlstSecretKey::key_gen(ikm.as_ref(), &[])
            .expect("key generation should not fail with valid IKM");
        Self { inner }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlsError> {
        let inner = BlstSecretKey::from_bytes(bytes)
            .map_err(|_| BlsError::InvalidSecretKey("invalid secret key bytes".to_string()))?;

        Ok(Self { inner })
    }

    pub fn to_bytes(&self) -> [u8; SECRET_KEY_BYTES_LEN] {
        self.inner.to_bytes()
    }

    /// Returns the raw secret key bytes.
    ///
    /// Each call produces a stack-allocated copy that is short-lived.
    /// The caller should wrap the result in `Zeroizing` if it needs to persist.
    pub fn raw_bytes(&self) -> [u8; SECRET_KEY_BYTES_LEN] {
        self.inner.to_bytes()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.inner.sk_to_pk())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.inner.sign(message, DST, &[]))
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey([REDACTED])")
    }
}

/// A [`SecretKey`] and the compressed bytes of its public key.
///
/// [`Self::from_secret_key`] derives the public key, so the two always match.
/// Derive it where blocking work is allowed, and give the pair to async code
/// that must not do the scalar multiplication.
///
/// # Examples
///
/// ```
/// use rvc_crypto::{Keypair, SecretKey};
///
/// let sk = SecretKey::generate();
/// let pubkey = sk.public_key().to_bytes();
/// let keypair = Keypair::from_secret_key(sk);
/// assert_eq!(keypair.pubkey_bytes(), pubkey);
/// ```
pub struct Keypair {
    secret_key: SecretKey,
    pubkey: [u8; PUBLIC_KEY_BYTES_LEN],
}

impl Keypair {
    /// Derive the public key of `secret_key`. This does one scalar multiplication.
    pub fn from_secret_key(secret_key: SecretKey) -> Self {
        let pubkey = secret_key.public_key().to_bytes();
        Self { secret_key, pubkey }
    }

    pub fn pubkey_bytes(&self) -> [u8; PUBLIC_KEY_BYTES_LEN] {
        self.pubkey
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    pub fn into_secret_key(self) -> SecretKey {
        self.secret_key
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keypair({:?}, 0x{})", self.secret_key, hex::encode(self.pubkey))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature(BlstSignature);

/// `from_bytes` does not run `KeyValidate`. Verification checks the bytes here.
fn validated_public_key(public_key: &PublicKey) -> Result<crypto_bls::PublicKey, BlsError> {
    let bytes = public_key.to_bytes();
    crypto_bls::PublicKey::from_validated_bytes(&bytes)
        .map_err(|_| BlsError::InvalidPublicKey("invalid public key bytes".to_string()))
}

/// `from_bytes` does not run the G2 subgroup check. Verification checks the bytes here.
fn validated_signature(signature: &Signature) -> Result<crypto_bls::Signature, BlsError> {
    let bytes = signature.to_bytes();
    crypto_bls::Signature::from_validated_bytes(&bytes)
        .map_err(|_| BlsError::InvalidSignature("invalid signature bytes".to_string()))
}

impl Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlsError> {
        BlstSignature::from_bytes(bytes)
            .map(Signature)
            .map_err(|_| BlsError::InvalidSignature("invalid signature bytes".to_string()))
    }

    pub fn to_bytes(&self) -> [u8; SIGNATURE_BYTES_LEN] {
        self.0.to_bytes()
    }

    pub fn verify(&self, public_key: &PublicKey, message: &[u8]) -> Result<(), BlsError> {
        let pk = validated_public_key(public_key)?;
        let sig = validated_signature(self)?;
        if crypto_bls::verify(&pk, message, &sig) {
            Ok(())
        } else {
            Err(BlsError::SignatureVerificationFailed)
        }
    }

    pub fn aggregate(signatures: &[&Signature]) -> Result<Self, BlsError> {
        if signatures.is_empty() {
            return Err(BlsError::InvalidSignature("cannot aggregate empty list".to_string()));
        }

        let blst_sigs: Vec<&BlstSignature> = signatures.iter().map(|s| &s.0).collect();
        let agg = AggregateSignature::aggregate(&blst_sigs, true)
            .map_err(|_| BlsError::InvalidSignature("signature aggregation failed".to_string()))?;

        Ok(Signature(agg.to_signature()))
    }

    pub fn verify_aggregate(
        &self,
        public_keys: &[&PublicKey],
        message: &[u8],
    ) -> Result<(), BlsError> {
        if public_keys.is_empty() {
            return Err(BlsError::InvalidPublicKey(
                "cannot verify with empty public key list".to_string(),
            ));
        }

        // `eth_fast_aggregate_verify` accepts an empty key list. The check
        // above keeps the empty-list error. Each key is checked before the sum.
        let validated =
            public_keys.iter().copied().map(validated_public_key).collect::<Result<Vec<_>, _>>()?;
        let sig = validated_signature(self)?;
        let key_refs: Vec<&crypto_bls::PublicKey> = validated.iter().collect();
        if crypto_bls::eth_fast_aggregate_verify(&key_refs, message, &sig) {
            Ok(())
        } else {
            Err(BlsError::SignatureVerificationFailed)
        }
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", self)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // Gate 1: tests round-trip raw key bytes for assertions; not a logging surface
    use super::*;

    #[test]
    fn test_secret_key_generation() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        assert_ne!(sk1.to_bytes(), sk2.to_bytes());
    }

    /// EIP-2335 test vector: the secret and the pubkey of its keystore examples.
    const EIP2335_SECRET_HEX: &str =
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    const EIP2335_PUBKEY_HEX: &str =
        "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";

    #[test]
    fn test_keypair_carries_the_known_pubkey_of_its_secret() {
        let secret = hex::decode(EIP2335_SECRET_HEX).expect("hex");
        let sk = SecretKey::from_bytes(&secret).expect("valid secret");
        let keypair = Keypair::from_secret_key(sk);

        assert_eq!(hex::encode(keypair.pubkey_bytes()), EIP2335_PUBKEY_HEX);
        assert_eq!(keypair.secret_key().public_key().to_bytes(), keypair.pubkey_bytes());
        let sk = keypair.into_secret_key();
        assert_eq!(hex::encode(sk.to_bytes()), EIP2335_SECRET_HEX);
    }

    #[test]
    fn test_keypair_debug_redacts_the_secret() {
        let secret = hex::decode(EIP2335_SECRET_HEX).expect("hex");
        let keypair = Keypair::from_secret_key(SecretKey::from_bytes(&secret).expect("valid"));
        let debug = format!("{keypair:?}");

        assert!(!debug.contains(EIP2335_SECRET_HEX));
        assert!(debug.contains("REDACTED"));
        assert!(debug.contains(EIP2335_PUBKEY_HEX));
    }

    #[test]
    fn test_secret_key_bytes_roundtrip() {
        let sk = SecretKey::generate();
        let bytes = sk.to_bytes();
        let sk_restored = SecretKey::from_bytes(&bytes).expect("valid bytes");
        assert_eq!(sk.to_bytes(), sk_restored.to_bytes());
    }

    #[test]
    fn test_public_key_bytes_roundtrip() {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let bytes = pk.to_bytes();
        let pk_restored = PublicKey::from_bytes(&bytes).expect("valid bytes");
        assert_eq!(pk.to_bytes(), pk_restored.to_bytes());
    }

    #[test]
    fn test_signature_bytes_roundtrip() {
        let sk = SecretKey::generate();
        let message = b"test message";
        let sig = sk.sign(message);
        let bytes = sig.to_bytes();
        let sig_restored = Signature::from_bytes(&bytes).expect("valid bytes");
        assert_eq!(sig.to_bytes(), sig_restored.to_bytes());
    }

    #[test]
    fn test_sign_and_verify() {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let message = b"test message";
        let sig = sk.sign(message);
        assert!(sig.verify(&pk, message).is_ok());
    }

    #[test]
    fn test_verify_wrong_message_fails() {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let message = b"test message";
        let wrong_message = b"wrong message";
        let sig = sk.sign(message);
        assert!(sig.verify(&pk, wrong_message).is_err());
    }

    #[test]
    fn test_verify_wrong_public_key_fails() {
        let sk = SecretKey::generate();
        let wrong_sk = SecretKey::generate();
        let wrong_pk = wrong_sk.public_key();
        let message = b"test message";
        let sig = sk.sign(message);
        assert!(sig.verify(&wrong_pk, message).is_err());
    }

    #[test]
    fn test_public_key_hex_display() {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let display = format!("{}", pk);
        assert!(display.starts_with("0x"));
        assert_eq!(display.len(), 2 + PUBLIC_KEY_BYTES_LEN * 2);
    }

    #[test]
    fn test_signature_hex_display() {
        let sk = SecretKey::generate();
        let sig = sk.sign(b"test");
        let display = format!("{}", sig);
        assert!(display.starts_with("0x"));
        assert_eq!(display.len(), 2 + SIGNATURE_BYTES_LEN * 2);
    }

    #[test]
    fn test_secret_key_debug_redacted() {
        let sk = SecretKey::generate();
        let debug = format!("{:?}", sk);
        assert_eq!(debug, "SecretKey([REDACTED])");
    }

    #[test]
    fn test_invalid_public_key_bytes() {
        let invalid_bytes = vec![0u8; 10];
        let result = PublicKey::from_bytes(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_secret_key_bytes() {
        let invalid_bytes = vec![0u8; 10];
        let result = SecretKey::from_bytes(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_signature_bytes() {
        let invalid_bytes = vec![0u8; 10];
        let result = Signature::from_bytes(&invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_aggregate_signatures() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();
        let message = b"aggregate test";

        let sig1 = sk1.sign(message);
        let sig2 = sk2.sign(message);

        let agg_sig = Signature::aggregate(&[&sig1, &sig2]).expect("aggregation should succeed");
        assert!(agg_sig.verify_aggregate(&[&pk1, &pk2], message).is_ok());
    }

    #[test]
    fn test_aggregate_empty_fails() {
        let result = Signature::aggregate(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn test_secret_key_raw_bytes_matches_to_bytes() {
        let sk = SecretKey::generate();
        let raw = sk.raw_bytes();
        let expected = sk.to_bytes();
        assert_eq!(raw, expected);
    }

    #[test]
    fn test_secret_key_from_bytes_raw_bytes_roundtrip() {
        let original = SecretKey::generate();
        let bytes = original.to_bytes();
        let restored = SecretKey::from_bytes(&bytes).expect("valid bytes");
        assert_eq!(restored.raw_bytes(), bytes);
    }

    #[test]
    fn test_secret_key_error_uses_generic_message() {
        let invalid_bytes = vec![0u8; 10];
        let result = SecretKey::from_bytes(&invalid_bytes);
        let err = result.unwrap_err();
        match err {
            BlsError::InvalidSecretKey(msg) => {
                assert_eq!(msg, "invalid secret key bytes");
            }
            _ => panic!("Expected InvalidSecretKey error"),
        }
    }

    #[test]
    fn test_public_key_error_uses_generic_message() {
        let invalid_bytes = vec![0u8; 10];
        let result = PublicKey::from_bytes(&invalid_bytes);
        let err = result.unwrap_err();
        match err {
            BlsError::InvalidPublicKey(msg) => {
                assert_eq!(msg, "invalid public key bytes");
            }
            _ => panic!("Expected InvalidPublicKey error"),
        }
    }

    #[test]
    fn test_signature_error_uses_generic_message() {
        let invalid_bytes = vec![0u8; 10];
        let result = Signature::from_bytes(&invalid_bytes);
        let err = result.unwrap_err();
        match err {
            BlsError::InvalidSignature(msg) => {
                assert_eq!(msg, "invalid signature bytes");
            }
            _ => panic!("Expected InvalidSignature error"),
        }
    }

    #[test]
    fn test_signature_aggregate_error_uses_generic_message() {
        let sk = SecretKey::generate();
        let message = b"test message";
        let sig = sk.sign(message);
        let mut corrupted_bytes = sig.to_bytes();
        corrupted_bytes[0] ^= 0xff;
        let corrupted_sig = Signature::from_bytes(&corrupted_bytes);
        if corrupted_sig.is_err() {
            return;
        }
        let corrupted_sig = corrupted_sig.unwrap();
        let result = Signature::aggregate(&[&corrupted_sig, &corrupted_sig]);
        if let Err(BlsError::InvalidSignature(msg)) = result {
            assert_eq!(msg, "signature aggregation failed");
        }
    }
}

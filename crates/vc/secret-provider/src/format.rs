use std::fmt;

use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use crate::SecretProviderError;

/// Detected format of secret data fetched from a provider.
pub enum SecretDataFormat {
    /// Raw 32-byte BLS secret key decoded from hex, in its own heap buffer.
    RawHex(Box<Zeroizing<[u8; 32]>>),
    /// EIP-2335 keystore JSON blob.
    KeystoreJson(Zeroizing<String>),
}

impl fmt::Debug for SecretDataFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RawHex(_) => f.debug_tuple("RawHex").field(&"<redacted>").finish(),
            Self::KeystoreJson(_) => f.debug_tuple("KeystoreJson").field(&"<redacted>").finish(),
        }
    }
}

/// Parse raw bytes from a cloud secret into a detected format.
///
/// Detection order:
/// 1. Try JSON parse — if valid JSON object, return `KeystoreJson`
/// 2. Trim whitespace, strip optional `0x` prefix, try hex decode — if 32 bytes, return `RawHex`
/// 3. Otherwise return `InvalidKeyMaterial`
///
/// The JSON check keeps no value of the document, and the hex digits decode
/// straight into the zeroized buffer of the key. Thus the only copy that this
/// function makes is the zeroized one that it returns.
pub fn parse_secret_data(data: &[u8]) -> Result<SecretDataFormat, SecretProviderError> {
    let text = std::str::from_utf8(data)
        .map_err(|_| SecretProviderError::InvalidKeyMaterial("data is not valid UTF-8".into()))?;

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(SecretProviderError::InvalidKeyMaterial("empty input".into()));
    }

    // A valid JSON text that starts with `{` is an object.
    if trimmed.starts_with('{') && serde_json::from_str::<IgnoredAny>(trimmed).is_ok() {
        return Ok(SecretDataFormat::KeystoreJson(Zeroizing::new(trimmed.to_owned())));
    }

    let hex_str = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    // The hex error contains one character of the secret, so it is dropped.
    let not_hex = || {
        SecretProviderError::InvalidKeyMaterial("data is neither valid JSON nor valid hex".into())
    };
    if hex_str.len() % 2 != 0 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(not_hex());
    }
    let len = hex_str.len() / 2;
    if len != 32 {
        return Err(SecretProviderError::InvalidKeyMaterial(format!(
            "hex decodes to {len} bytes, expected 32"
        )));
    }

    let mut key = Box::new(Zeroizing::new([0u8; 32]));
    hex::decode_to_slice(hex_str, &mut key[..]).map_err(|_| not_hex())?;
    Ok(SecretDataFormat::RawHex(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_64_char_hex() {
        let hex = "a".repeat(64);
        let result = parse_secret_data(hex.as_bytes()).unwrap();
        match result {
            SecretDataFormat::RawHex(key) => {
                assert_eq!(key.len(), 32);
                assert!(key.iter().all(|&b| b == 0xaa));
            }
            _ => panic!("expected RawHex"),
        }
    }

    #[test]
    fn test_valid_0x_prefixed_hex() {
        let hex = format!("0x{}", "bb".repeat(32));
        let result = parse_secret_data(hex.as_bytes()).unwrap();
        match result {
            SecretDataFormat::RawHex(key) => {
                assert_eq!(key.len(), 32);
                assert!(key.iter().all(|&b| b == 0xbb));
            }
            _ => panic!("expected RawHex"),
        }
    }

    #[test]
    fn test_valid_keystore_json() {
        let json = r#"{"crypto":{"kdf":{"function":"scrypt"}},"version":4}"#;
        let result = parse_secret_data(json.as_bytes()).unwrap();
        match result {
            SecretDataFormat::KeystoreJson(s) => {
                assert!(s.contains("\"version\":4"));
            }
            _ => panic!("expected KeystoreJson"),
        }
    }

    #[test]
    fn test_raw_hex_holds_a_pointer_not_the_key() {
        let SecretDataFormat::RawHex(key) = parse_secret_data("dd".repeat(32).as_bytes()).unwrap()
        else {
            panic!("expected RawHex");
        };
        assert_eq!(
            std::mem::size_of_val(&key),
            std::mem::size_of::<usize>(),
            "a move of a parsed raw key must copy a pointer, not the key bytes"
        );
    }

    #[test]
    fn test_json_that_is_not_an_object_is_not_a_keystore() {
        for data in ["[1, 2]", "\"text\"", "{\"open\": 1"] {
            let result = parse_secret_data(data.as_bytes()).map_err(|err| err.to_string());
            assert!(
                matches!(&result, Err(err) if err == "invalid key material: data is neither valid JSON nor valid hex"),
                "input {data}: {result:?}"
            );
        }
    }

    #[test]
    fn test_hex_of_wrong_length_names_the_length() {
        let err = parse_secret_data("ab".repeat(33).as_bytes()).unwrap_err();
        assert_eq!(err.to_string(), "invalid key material: hex decodes to 33 bytes, expected 32");
    }

    #[test]
    fn test_invalid_hex_length_63() {
        let hex = "a".repeat(63);
        let err = parse_secret_data(hex.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("invalid"), "got: {err}");
    }

    #[test]
    fn test_non_utf8_bytes() {
        let data = [0xff, 0xfe, 0xfd];
        let err = parse_secret_data(&data).unwrap_err();
        assert!(err.to_string().contains("UTF-8"), "got: {err}");
    }

    #[test]
    fn test_random_string() {
        let data = b"hello world this is not hex or json";
        let err = parse_secret_data(data).unwrap_err();
        assert!(err.to_string().contains("neither valid JSON nor valid hex"), "got: {err}");
    }

    #[test]
    fn test_hex_error_has_no_character_of_the_secret() {
        let secret = format!("{}@", "a".repeat(63));
        let err = parse_secret_data(secret.as_bytes()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid key material: data is neither valid JSON nor valid hex"
        );
    }

    #[test]
    fn test_empty_input() {
        let err = parse_secret_data(b"").unwrap_err();
        assert!(err.to_string().contains("empty"), "got: {err}");
    }

    #[test]
    fn test_hex_with_whitespace() {
        let hex = format!("  {}  \n", "cc".repeat(32));
        let result = parse_secret_data(hex.as_bytes()).unwrap();
        match result {
            SecretDataFormat::RawHex(key) => {
                assert!(key.iter().all(|&b| b == 0xcc));
            }
            _ => panic!("expected RawHex"),
        }
    }

    #[test]
    fn test_uppercase_hex() {
        let hex = "AB".repeat(32);
        let result = parse_secret_data(hex.as_bytes()).unwrap();
        match result {
            SecretDataFormat::RawHex(key) => {
                assert!(key.iter().all(|&b| b == 0xab));
            }
            _ => panic!("expected RawHex"),
        }
    }
}

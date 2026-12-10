//! #1167: a keystore file read leaves no copy of the keystore in freed heap
//! memory.
//!
//! `CanaryScan` counts each heap block that still holds the ciphertext of the
//! keystore when it is freed or reallocated. `Keystore::from_file` and
//! `read_secret_from_file` read into `Zeroizing` buffers, and the keystore
//! types zeroize on drop, so they must count zero. The plain `String` of
//! `std::fs::read_to_string` shows that the scan sees a copy that is not
//! zeroized.
//!
//! This binary holds one test: the counters are process-global.

use rvc_crypto::test_utils::{canary_copies_freed_by, CanaryScan};
use rvc_crypto::{read_secret_from_file, EncryptionKdf, Keystore, SecretKey};

#[global_allocator]
static GLOBAL: CanaryScan = CanaryScan;

const PASSWORD: &str = "rvc-1167-keystore-file-password";

#[test]
fn test_keystore_file_read_leaves_no_plain_copy_in_freed_memory() {
    let dir = tempfile::tempdir().expect("create a temp dir");
    let path = dir.path().join("keystore.json");
    let secret_key = SecretKey::generate();
    let pubkey = secret_key.public_key().to_bytes();
    let keystore = Keystore::encrypt(
        &secret_key,
        PASSWORD.as_bytes(),
        "",
        EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt the keystore");
    keystore.to_file(&path).expect("write the keystore file");
    let ciphertext: &'static [u8] =
        Box::leak(keystore.crypto.cipher.message.clone().into_bytes().into_boxed_slice());

    let plain_read = canary_copies_freed_by(ciphertext, || {
        let text = std::fs::read_to_string(&path).expect("read the keystore file");
        assert!(text.contains("crypto"));
    });
    assert!(plain_read > 0, "the scan must see the plain String of read_to_string");

    let from_file = canary_copies_freed_by(ciphertext, || {
        let read = Keystore::from_file(&path).expect("read the keystore file");
        let decrypted = read.decrypt(PASSWORD.as_bytes()).expect("decrypt the keystore");
        assert_eq!(decrypted.public_key().to_bytes(), pubkey);
    });
    assert_eq!(from_file, 0, "Keystore::from_file left a plain copy of the keystore");

    let handle_read = canary_copies_freed_by(ciphertext, || {
        let file = std::fs::File::open(&path).expect("open the keystore file");
        let text = read_secret_from_file(&file, |text| text).expect("read the keystore file");
        assert!(Keystore::from_json(&text).is_ok());
    });
    assert_eq!(handle_read, 0, "read_secret_from_file left a plain copy of the keystore");
}

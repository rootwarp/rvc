//! #1167: a key that a secret provider fetches leaves no copy of its key
//! material in freed heap memory.
//!
//! `CanaryScan` counts each heap block that still holds a canary when it is
//! freed or reallocated. The canaries are the start of the raw key, the start
//! of its hex text, the ciphertext of the keystore and the keystore password.
//! The raw key canary also checks the key that a keystore decrypts to, and a
//! keystore that fails its parse part-way is scanned too.
//! The parse of the fetched data and the conversion to a secret key keep each
//! copy in a `Zeroizing` buffer, or make no copy, so each scan must count
//! zero. With the `gcp-secret` feature, the same scans run through the GCP
//! fetch with a stub client. A plain `serde_json::Value` parse shows that the
//! scan sees a copy that is not zeroized.
//!
//! This binary holds one test: the counters are process-global.

use crypto::test_utils::{canary_copies_freed_by, CanaryScan};
use crypto::{EncryptionKdf, Keystore, SecretKey};
use rvc_secret_provider::format::{parse_secret_data, SecretDataFormat};
use rvc_secret_provider::key_source_manager::convert_key_material;
use rvc_secret_provider::KeyMaterial;
use zeroize::Zeroizing;

#[global_allocator]
static GLOBAL: CanaryScan = CanaryScan;

const RAW_KEY: [u8; 32] = [
    0x3c, 0x5a, 0xe1, 0x07, 0x9b, 0x42, 0xd8, 0x6f, 0x11, 0xc3, 0x7e, 0x95, 0x2b, 0xf0, 0x64, 0xa8,
    0x0d, 0x39, 0xb7, 0x5e, 0xc1, 0x82, 0x4f, 0xe6, 0x73, 0x1a, 0x9c, 0x28, 0xd5, 0x60, 0xbe, 0x47,
];
/// The hex text of `RAW_KEY`, as a provider stores it, with a line end.
const RAW_HEX: &str = "0x3c5ae1079b42d86f11c37e952bf064a80d39b75ec1824fe6731a9c28d560be47\n";
/// The start of `RAW_KEY`. A heap block that holds it holds a part of the key.
const RAW_KEY_CANARY: &[u8] = RAW_KEY.split_at(8).0;
/// The start of the hex digits of `RAW_HEX`.
const RAW_HEX_CANARY: &[u8] = RAW_HEX.as_bytes().split_at(18).0.split_at(2).1;
const PASSWORD: &str = "rvc-1167-password-canary";

fn material(format: SecretDataFormat, password: &str) -> KeyMaterial {
    match format {
        SecretDataFormat::RawHex(key) => KeyMaterial::RawKey(key),
        SecretDataFormat::KeystoreJson(keystore_json) => {
            KeyMaterial::Keystore { keystore_json, password: Zeroizing::new(password.to_owned()) }
        }
    }
}

/// Parses `data` as a provider does and converts it to a secret key.
fn load(data: &[u8]) -> SecretKey {
    let format = parse_secret_data(data).expect("parse the secret data");
    convert_key_material("canary", material(format, PASSWORD)).expect("convert the key material")
}

#[cfg(feature = "gcp-secret")]
mod gcp {
    use google_cloud_gax::options::RequestOptions;
    use google_cloud_gax::response::Response;
    use google_cloud_secretmanager_v1::client::SecretManagerService;
    use google_cloud_secretmanager_v1::model::{
        AccessSecretVersionRequest, AccessSecretVersionResponse, SecretPayload,
    };
    use google_cloud_secretmanager_v1::stub::SecretManagerService as SecretManagerStub;
    use rvc_secret_provider::gcp::{GcpSecretProvider, GcpSecretProviderConfig};
    use rvc_secret_provider::{key_source_manager::convert_key_material, SecretProvider};

    use super::{SecretKey, PASSWORD, RAW_HEX};

    /// Gives each payload in a new buffer, as the client does when it decodes
    /// the base64 text of a response.
    #[derive(Debug)]
    struct Payloads {
        keystore_json: &'static [u8],
    }

    impl SecretManagerStub for Payloads {
        fn access_secret_version(
            &self,
            req: AccessSecretVersionRequest,
            _options: RequestOptions,
        ) -> impl std::future::Future<
            Output = google_cloud_secretmanager_v1::Result<Response<AccessSecretVersionResponse>>,
        > + Send {
            let data: &[u8] = match req.name.as_str() {
                "projects/p/secrets/raw/versions/latest" => RAW_HEX.as_bytes(),
                "projects/p/secrets/keystore/versions/latest" => self.keystore_json,
                "projects/p/secrets/keystore-password/versions/latest" => PASSWORD.as_bytes(),
                other => panic!("unexpected secret version {other}"),
            };
            let body = AccessSecretVersionResponse::new()
                .set_payload(SecretPayload::new().set_data(data.to_vec()));
            std::future::ready(Ok(Response::from(body)))
        }
    }

    pub struct Gcp {
        provider: GcpSecretProvider,
        runtime: tokio::runtime::Runtime,
    }

    impl Gcp {
        pub fn new(keystore_json: &'static [u8]) -> Self {
            let client = SecretManagerService::from_stub(Payloads { keystore_json });
            let config =
                GcpSecretProviderConfig { project_id: "p".to_string(), prefix: String::new() };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build the runtime");
            Self { provider: GcpSecretProvider::from_client(client, config), runtime }
        }

        /// Fetches the secret `id` and converts it to a secret key.
        pub fn load(&self, id: &str) -> SecretKey {
            let material =
                self.runtime.block_on(self.provider.fetch_key(id)).expect("fetch the secret");
            convert_key_material(id, material).expect("convert the key material")
        }
    }
}

#[test]
#[allow(clippy::disallowed_methods)] // Gate 1: the test compares key bytes and pubkeys; not a logging surface
fn test_fetched_key_material_leaves_no_plain_copy_in_freed_memory() {
    let secret_key = SecretKey::from_bytes(&RAW_KEY).expect("a valid secret key");
    let pubkey = secret_key.public_key().to_bytes();
    let keystore = Keystore::encrypt(
        &secret_key,
        PASSWORD.as_bytes(),
        "",
        EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt the keystore");
    let keystore_json: &'static [u8] =
        Box::leak(keystore.to_json().expect("keystore json").into_bytes().into_boxed_slice());
    let ciphertext_canary: &'static [u8] =
        Box::leak(keystore.crypto.cipher.message.clone().into_bytes().into_boxed_slice());

    let plain_parse = canary_copies_freed_by(ciphertext_canary, || {
        let text = std::str::from_utf8(keystore_json).expect("utf-8");
        drop(serde_json::from_str::<serde_json::Value>(text).expect("json"));
    });
    assert!(plain_parse > 0, "the scan must see the strings of a serde_json::Value");

    let raw_key = canary_copies_freed_by(RAW_KEY_CANARY, || {
        assert_eq!(load(RAW_HEX.as_bytes()).public_key().to_bytes(), pubkey);
    });
    assert_eq!(raw_key, 0, "the parse of a raw hex key left a plain copy of the key");

    let raw_hex = canary_copies_freed_by(RAW_HEX_CANARY, || {
        assert_eq!(load(RAW_HEX.as_bytes()).public_key().to_bytes(), pubkey);
    });
    assert_eq!(raw_hex, 0, "the parse of a raw hex key left a plain copy of its text");

    let keystore_copies = canary_copies_freed_by(ciphertext_canary, || {
        assert_eq!(load(keystore_json).public_key().to_bytes(), pubkey);
    });
    assert_eq!(keystore_copies, 0, "the keystore parse left a plain copy of the keystore");

    let decrypted = canary_copies_freed_by(RAW_KEY_CANARY, || {
        assert_eq!(load(keystore_json).public_key().to_bytes(), pubkey);
    });
    assert_eq!(decrypted, 0, "the keystore decrypt left a plain copy of the key");

    // `crypto` is the first key, so the parse fails after it made the `Crypto`.
    let mut bad_uuid: serde_json::Value =
        serde_json::from_slice(keystore_json).expect("keystore json");
    bad_uuid["uuid"] = "not-a-uuid".into();
    let bad_uuid_json = bad_uuid.to_string();
    drop(bad_uuid);
    assert!(bad_uuid_json.starts_with("{\"crypto\":"), "{bad_uuid_json}");
    let bad_uuid_json: &'static [u8] = Box::leak(bad_uuid_json.into_bytes().into_boxed_slice());
    let failed_parse = canary_copies_freed_by(ciphertext_canary, || {
        let format = parse_secret_data(bad_uuid_json).expect("parse the secret data");
        let err = convert_key_material("canary", material(format, PASSWORD))
            .expect_err("a keystore with a bad uuid is refused");
        assert!(err.to_string().contains("invalid keystore JSON"), "got {err}");
    });
    assert_eq!(failed_parse, 0, "a failed keystore parse left a plain copy of the keystore");

    let mut unsupported: serde_json::Value =
        serde_json::from_slice(keystore_json).expect("keystore json");
    unsupported["version"] = 5.into();
    let unsupported_json = unsupported.to_string();
    drop(unsupported);
    let unsupported_json: &'static [u8] =
        Box::leak(unsupported_json.into_bytes().into_boxed_slice());
    let refused = canary_copies_freed_by(ciphertext_canary, || {
        let format = parse_secret_data(unsupported_json).expect("parse the secret data");
        let err = convert_key_material("canary", material(format, PASSWORD))
            .expect_err("keystore version 5 is refused");
        assert!(err.to_string().contains("Unsupported keystore version: 5"), "got {err}");
    });
    assert_eq!(refused, 0, "a refused keystore left a plain copy of the keystore");

    #[cfg(feature = "gcp-secret")]
    {
        let gcp = gcp::Gcp::new(keystore_json);
        let scans: [(&str, &'static [u8], &str); 5] = [
            ("raw", RAW_KEY_CANARY, "raw key"),
            ("raw", RAW_HEX_CANARY, "raw key text"),
            ("keystore", ciphertext_canary, "keystore"),
            ("keystore", RAW_KEY_CANARY, "decrypted key"),
            ("keystore", PASSWORD.as_bytes(), "password"),
        ];
        for (id, canary, what) in scans {
            let copies = canary_copies_freed_by(canary, || {
                assert_eq!(gcp.load(id).public_key().to_bytes(), pubkey);
            });
            assert_eq!(copies, 0, "the GCP fetch of {id} left a plain copy of the {what}");
        }
    }
}

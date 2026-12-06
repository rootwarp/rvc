//! #1302: keys that boot loads from the Web3Signer of `--remote-signer-url`,
//! with the production adapters behind the real router.
//!
//! The next start loads such a key again, so the Keymanager API lists it as
//! read-only and both DELETE endpoints refuse it: no export entry, no
//! denylist write, and the key keeps signing.

use std::time::Duration;

use keymanager_api::traits::DeleteRemoteKeyError;
use serde_json::{json, Value};

use super::export_floor::{chain_gvr, recorded_pubkeys};
use super::grpc_delete::{encrypted, send, server};
use super::*;
use crate::deletion_denylist::DeletionDenylist;

const STARTUP_URL: &str = "https://web3signer.example.com:9000";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_web3signer_key_is_read_only_and_refused_by_both_deletes() {
    let fixture = remote_and_keystore_fixture();
    let startup = SecretKey::generate().public_key();
    let startup_pk = startup.to_bytes();
    let config = remote_signer_client::RemoteSignerConfig::new(STARTUP_URL);
    let signer =
        Arc::new(remote_signer_client::RemoteSigner::new(config, vec![startup_pk]).unwrap());
    fixture.composite.add_remote_key(startup_pk, signer);
    fixture.pubkey_map.write().insert(startup_pk, startup);
    let (key_gen_tx, _rx) = watch::channel(0u64);
    let remote: Arc<dyn RemoteKeyManager> = Arc::new(
        RemoteKeyManagerAdapter::new(
            Arc::clone(&fixture.composite),
            None,
            fixture.pubkey_map.clone(),
            key_gen_tx,
        )
        .with_tracked_keys(Arc::clone(&fixture.tracked_keys))
        .with_startup_keys(STARTUP_URL, vec![startup_pk]),
    );
    let local = SecretKey::generate();
    let local_pk = local.public_key().to_bytes();
    let (startup_hex, local_hex) = (pubkey_hex(startup_pk), pubkey_hex(local_pk));
    let db = Arc::new(SlashingDb::open_in_memory().unwrap());
    for hex_key in [&startup_hex, &local_hex] {
        db.seed_attestation(hex_key, 3, 4, None, &chain_gvr()).expect("attestation");
    }
    let server = server(fixture.keystore, remote, &fixture.store, db, Duration::ZERO);
    let imported = send(server.router(), "POST", "/eth/v1/keystores", encrypted(&local)).await;
    assert_eq!(imported["data"][0]["status"], "imported", "{imported}");

    let listed = send(server.router(), "GET", "/eth/v1/remotekeys", json!({})).await;
    assert_eq!(
        listed["data"],
        json!([{ "pubkey": startup_hex, "url": STARTUP_URL, "readonly": true }]),
        "{listed}"
    );

    let delete = json!({ "pubkeys": [startup_hex] });
    let body = send(server.router(), "DELETE", "/eth/v1/remotekeys", delete).await;
    assert_eq!(
        body["data"],
        json!([{ "status": "error", "message": DeleteRemoteKeyError::ReadOnly.to_string() }]),
        "{body}"
    );

    let delete = json!({ "pubkeys": [startup_hex, local_hex] });
    let body = send(server.router(), "DELETE", "/eth/v1/keystores", delete).await;
    assert_eq!(body["data"][0]["status"], "error", "{body}");
    assert_eq!(body["data"][1]["status"], "deleted", "{body}");
    let interchange: Value =
        serde_json::from_str(body["slashing_protection"].as_str().expect("interchange"))
            .expect("json");
    assert_eq!(recorded_pubkeys(&interchange), vec![local_hex.as_str()], "only L is exported");

    let denylist = DeletionDenylist::load(fixture.keystore_dir.path()).expect("denylist");
    assert!(!denylist.contains(&startup_pk), "K is not on the denylist");
    assert!(fixture.composite.has_typed_remote(&startup_pk), "K keeps signing");
    assert!(fixture.pubkey_map.read().contains_key(&startup_pk), "K keeps its duties");
}

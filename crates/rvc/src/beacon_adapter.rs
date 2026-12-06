//! Adapter implementations for beacon client traits.
//!
//! Bridges `Arc<dyn BeaconNodeClient>` (main pool or proposer `BnManager`) to
//! the `BeaconBlockClient` interface required by `BlockService` via a newtype
//! wrapper (orphan rule compliance).

use std::sync::Arc;

use async_trait::async_trait;
use block_service::{
    BeaconBlockClient, BlockServiceError, BuilderConfig, ProduceBlockResponse, ProduceDuty,
    RankedBlock, WireBody,
};
use bn_manager::{BeaconNodeClient, ProduceDuty as BnProduceDuty};

fn bn_duty(duty: ProduceDuty) -> BnProduceDuty {
    BnProduceDuty {
        expected_proposer_index: duty.expected_proposer_index,
        expected_parent_root: duty.expected_parent_root,
        alternate_parent_root: duty.alternate_parent_root,
        parent_closed: duty.parent_closed,
        expected_fee_recipient: duty.expected_fee_recipient,
        expected_consensus_version: duty.expected_consensus_version,
        shape: duty.shape,
    }
}
use eth_types::{SignedBeaconBlock, SignedBlindedBeaconBlock, SignedBlockContentsJson, Slot};

/// Block client over the main pool, with an optional proposer pool.
///
/// Produce and publish go to the proposer pool while it has an admitted
/// node. The duty fence watches the main pool and the proposer pool's
/// revocation generation, including when that pool is empty, so a node
/// granted after the fence is still watched. If either generation moves
/// before the signer's last check before BLS (after the slashing
/// reservation), the block is not signed. A BLS call already started is not
/// stopped. For Gloas, a move before the signer's entry check for the
/// envelope drops the envelope; a move after that check, or after it is
/// signed, does not stop its publish. No admitted main node fails the fence
/// even when a proposer node is admitted.
pub struct BeaconBlockAdapter {
    main: Arc<dyn BeaconNodeClient>,
    proposer: Option<Arc<dyn BeaconNodeClient>>,
}

impl BeaconBlockAdapter {
    /// Main pool only. An empty `proposer_nodes` list uses this.
    pub fn new(main: Arc<dyn BeaconNodeClient>) -> Self {
        Self { main, proposer: None }
    }

    /// Main pool plus a proposer pool. Both stay installed when the proposer
    /// pool has nobody admitted, so a later monitor pass can route back.
    pub fn with_proposer(
        main: Arc<dyn BeaconNodeClient>,
        proposer: Arc<dyn BeaconNodeClient>,
    ) -> Self {
        Self { main, proposer: Some(proposer) }
    }

    /// Pool that would serve the next produce call.
    pub fn production(&self) -> Arc<dyn BeaconNodeClient> {
        Arc::clone(self.route())
    }

    fn route(&self) -> &Arc<dyn BeaconNodeClient> {
        match &self.proposer {
            Some(proposer) if proposer.duty_fence().is_ok() => proposer,
            _ => &self.main,
        }
    }
}

#[async_trait]
impl BeaconBlockClient for BeaconBlockAdapter {
    fn duty_fence(&self) -> Result<beacon::DutyFence, BlockServiceError> {
        let main = self.main.duty_fence().map_err(BlockServiceError::from)?;
        let Some(proposer) = &self.proposer else {
            return Ok(main);
        };
        // Sample before `duty_fence`. A revoke between the two attaches the
        // pre-revoke generation, so `holds` is false. A sample taken after
        // `NoAdmittedNode` can observe the post-revoke generation and stay open.
        let proposer_watch = proposer.revocation_watch();
        match proposer.duty_fence() {
            Ok(_) | Err(beacon::BeaconError::NoAdmittedNode) => Ok(main.and_fence(proposer_watch)),
            Err(other) => Err(BlockServiceError::from(other)),
        }
    }

    async fn produce_block_v3(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        self.route()
            .produce_block_v3(slot, randao_reveal, graffiti, builder_boost_factor)
            .await
            .map_err(Into::into)
    }

    async fn produce_block_v3_for_duty(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: ProduceDuty,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        self.route()
            .produce_block_v3_for_duty(
                slot,
                randao_reveal,
                graffiti,
                builder_boost_factor,
                bn_duty(duty),
            )
            .await
            .map_err(Into::into)
    }

    async fn produce_block_v3_ranked(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
    ) -> Result<Vec<RankedBlock>, BlockServiceError> {
        let duty = duty.map(bn_duty);
        self.route()
            .produce_block_v3_ranked(slot, randao_reveal, graffiti, builder_boost_factor, duty)
            .await
            .map_err(Into::into)
    }

    async fn produce_block_v3_ranked_by(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<RankedBlock>, BlockServiceError> {
        let duty = duty.map(bn_duty);
        self.route()
            .produce_block_v3_ranked_by(
                slot,
                randao_reveal,
                graffiti,
                builder_boost_factor,
                duty,
                deadline,
            )
            .await
            .map_err(Into::into)
    }

    async fn produce_block_v4(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        self.route()
            .produce_block_v4(slot, randao_reveal, graffiti, builder_config)
            .await
            .map_err(Into::into)
    }

    async fn produce_block_v4_by(
        &self,
        slot: Slot,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
        duty: Option<ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        self.route()
            .produce_block_v4_by(
                slot,
                randao_reveal,
                graffiti,
                builder_config,
                duty.map(bn_duty),
                deadline,
            )
            .await
            .map_err(Into::into)
    }

    async fn publish_block(
        &self,
        signed_block: &SignedBeaconBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.route()
            .publish_block(signed_block, consensus_version, builder_url)
            .await
            .map_err(BlockServiceError::from)
    }

    async fn publish_block_contents(
        &self,
        contents: &SignedBlockContentsJson,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.route()
            .publish_block_contents(contents, consensus_version, builder_url)
            .await
            .map_err(BlockServiceError::from)
    }

    async fn publish_blinded_block(
        &self,
        signed_block: &SignedBlindedBeaconBlock,
        consensus_version: &str,
    ) -> Result<(), BlockServiceError> {
        self.route()
            .publish_blinded_block(signed_block, consensus_version)
            .await
            .map_err(BlockServiceError::from)
    }

    async fn publish_block_ssz(
        &self,
        ssz_bytes: &[u8],
        consensus_version: &str,
        is_blinded: bool,
        builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.route()
            .publish_block_ssz(ssz_bytes, consensus_version, is_blinded, builder_url)
            .await
            .map_err(BlockServiceError::from)
    }

    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &WireBody,
        blobs: &WireBody,
        kzg_proofs: &WireBody,
        consensus_version: &str,
        broadcast_validation: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.route()
            .publish_execution_payload_envelope(
                signed_envelope,
                blobs,
                kzg_proofs,
                consensus_version,
                broadcast_validation,
            )
            .await
            .map_err(|e| BlockServiceError::Beacon(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beacon::{
        HEADER_ETH_BLOB_DATA_INCLUDED, HEADER_ETH_BUILDER_URL, HEADER_ETH_CONSENSUS_VERSION,
        HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH,
    };
    use block_service::BeaconBlockClient;
    use bn_manager::{BnManager, BnManagerConfig, MockBeaconNodeClient};
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_signed_block() -> SignedBeaconBlock {
        SignedBeaconBlock {
            message: eth_types::external_vector_deneb_block(),
            signature: vec![0xaa; 96],
        }
    }

    fn block_response_template(payload_value: &str) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .insert_header("Eth-Consensus-Version", "deneb")
            .insert_header("Eth-Execution-Payload-Blinded", "false")
            .insert_header("Eth-Execution-Payload-Value", payload_value)
            .set_body_string(
                r#"{"data":{"slot":"1","proposer_index":"0","parent_root":"0x00","state_root":"0x00","body":{}}}"#,
            )
    }

    /// #949 (RSA N8, B4): the proposer watch is sampled before the
    /// proposer's `duty_fence`. A revoke of its last node between the two
    /// gives `NoAdmittedNode`, and the block fence must not hold. A sample
    /// after the fence, or a fence that drops the watch on `NoAdmittedNode`,
    /// would hold.
    #[test]
    fn a_proposer_revoke_between_the_watch_sample_and_the_fence_breaks_the_fence() {
        let main = Arc::new(MockBeaconNodeClient::new());
        let proposer = Arc::new(MockBeaconNodeClient::new());
        proposer.revoke_in_duty_fence();
        let adapter = BeaconBlockAdapter::with_proposer(main, proposer.clone());

        let fence = adapter.duty_fence().expect("no admitted proposer node still fences on main");

        assert_eq!(proposer.duty_fence_calls(), 1, "the proposer fence ran once");
        assert!(!fence.holds(), "the fence must carry the pre-revoke proposer generation");
    }

    /// #949 (Harper N9, B5): a proposer `duty_fence` error other than
    /// `NoAdmittedNode` fails the block fence. A fence that takes every error
    /// as `NoAdmittedNode` would hold with an unchecked proposer admission.
    #[test]
    fn a_proposer_fence_error_other_than_no_admitted_node_fails_the_fence() {
        let main = Arc::new(MockBeaconNodeClient::new());
        let proposer = Arc::new(MockBeaconNodeClient::new());
        let _ = proposer.track_admission();
        proposer.fail_duty_fence("proposer pool down");
        let adapter = BeaconBlockAdapter::with_proposer(main, proposer.clone());

        let result = adapter.duty_fence();

        assert_eq!(proposer.duty_fence_calls(), 1, "the proposer fence ran once");
        match result {
            Err(BlockServiceError::Beacon(message)) => assert!(
                message.contains("proposer pool down"),
                "the proposer error must pass through, got {message:?}"
            ),
            Err(other) => panic!("expected the proposer beacon error, got {other:?}"),
            Ok(fence) => {
                panic!("no fence may come from a failed proposer fence, holds={}", fence.holds())
            }
        }
    }

    /// First proposer node down → second is used and a block is produced.
    #[tokio::test]
    async fn test_block_production_fails_over_to_second_proposer_node() {
        let primary = MockServer::start().await;
        let secondary = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/42"))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .expect(1..)
            .mount(&primary)
            .await;

        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/42"))
            .respond_with(block_response_template("9001"))
            .expect(1..)
            .mount(&secondary)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![primary.uri(), secondary.uri()]))
            .expect("proposer BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));

        let produced = adapter
            .produce_block_v3(42, "0xrandao", None, None)
            .await
            .expect("failover produce_block_v3");
        assert_eq!(produced.execution_payload_value.as_deref(), Some("9001"));
        assert_eq!(produced.consensus_version, "deneb");
    }

    /// A closed parent set has no parent roots, so only the flag stops the block.
    #[tokio::test]
    async fn test_closed_parent_set_rejects_the_block_of_the_pool() {
        const SLOT: Slot = 3_000_000;
        let node = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/eth/v3/validator/blocks/{SLOT}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Eth-Consensus-Version", "deneb")
                    .insert_header("Eth-Execution-Payload-Blinded", "false")
                    .insert_header("Eth-Execution-Payload-Value", "1")
                    .set_body_string(include_str!(
                        "../../eth-types/tests/fixtures/beacon_api/deneb_block_contents.json"
                    )),
            )
            .mount(&node)
            .await;
        let manager = BnManager::new(BnManagerConfig::new(vec![node.uri()])).expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));
        let open = ProduceDuty {
            expected_proposer_index: 42,
            expected_parent_root: None,
            alternate_parent_root: None,
            parent_closed: false,
            expected_fee_recipient: None,
            expected_consensus_version: eth_types::ForkName::Deneb,
            shape: beacon::ShapeConstraint::Any,
        };
        adapter
            .produce_block_v3_for_duty(SLOT, "0xrandao", None, None, open)
            .await
            .expect("an open set accepts the block");

        let closed = ProduceDuty { parent_closed: true, ..open };
        let err = adapter
            .produce_block_v3_for_duty(SLOT, "0xrandao", None, None, closed)
            .await
            .expect_err("a closed set accepts no block");
        assert!(err.to_string().contains("bn 0 parent"), "{err}");
    }

    /// Empty proposer pool → main BnManager is used (request hits main endpoint).
    #[tokio::test]
    async fn test_empty_proposer_nodes_uses_main_bn_manager() {
        let main = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/7"))
            .respond_with(block_response_template("111"))
            .expect(1)
            .mount(&main)
            .await;

        let main_mgr =
            BnManager::new(BnManagerConfig::new(vec![main.uri()])).expect("main BnManager");
        // Mirrors main.rs: no proposer pool → wrap the main pool.
        let adapter = BeaconBlockAdapter::new(Arc::new(main_mgr));

        let produced = adapter
            .produce_block_v3(7, "0xrandao", None, None)
            .await
            .expect("main-pool produce_block_v3");
        assert_eq!(produced.execution_payload_value.as_deref(), Some("111"));
    }

    fn recording_pool() -> (
        Arc<bn_manager::MockBeaconNodeClient>,
        BeaconBlockAdapter,
        Arc<bn_manager::MockBeaconNodeClient>,
    ) {
        let main = Arc::new(bn_manager::MockBeaconNodeClient::new());
        let proposer = Arc::new(bn_manager::MockBeaconNodeClient::new());
        let adapter = BeaconBlockAdapter::with_proposer(
            main.clone() as Arc<dyn bn_manager::BeaconNodeClient>,
            proposer.clone() as Arc<dyn bn_manager::BeaconNodeClient>,
        );
        (main, adapter, proposer)
    }

    /// The V3 deadline is stored on the routed proposer pool, per call.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_adapter_forwards_the_v3_deadline_to_the_pool() {
        let (main, adapter, proposer) = recording_pool();
        let first = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
        let second = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
        let _ = adapter.produce_block_v3_ranked_by(1, "0x", None, None, None, Some(first)).await;
        let _ = adapter.produce_block_v3_ranked_by(2, "0x", None, None, None, Some(second)).await;
        let _ = adapter.produce_block_v3_ranked_by(3, "0x", None, None, None, None).await;
        assert_eq!(
            proposer.recorded_deadline(),
            vec![
                (bn_manager::RecordedProduce::V3, Some(first)),
                (bn_manager::RecordedProduce::V3, Some(second)),
                (bn_manager::RecordedProduce::V3, None),
            ]
        );
        assert!(main.recorded_deadline().is_empty());
    }

    /// The V4 deadline is stored on the routed proposer pool, per call.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_adapter_forwards_the_v4_deadline_to_the_pool() {
        let (main, adapter, proposer) = recording_pool();
        let config = BuilderConfig::default();
        let first = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
        let second = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
        let _ = adapter.produce_block_v4_by(1, "0x", None, &config, None, Some(first)).await;
        let _ = adapter.produce_block_v4_by(2, "0x", None, &config, None, Some(second)).await;
        let _ = adapter.produce_block_v4_by(3, "0x", None, &config, None, None).await;
        let recorded = proposer.recorded_deadline();
        assert!(
            recorded.iter().all(|(kind, _)| *kind == bn_manager::RecordedProduce::V4),
            "V4 produce must not record a V3 call: {recorded:?}"
        );
        assert_eq!(
            recorded.into_iter().map(|(_, deadline)| deadline).collect::<Vec<_>>(),
            vec![Some(first), Some(second), None]
        );
        assert!(main.recorded_deadline().is_empty());
        assert!(proposer.produce_block_v3_calls().is_empty(), "V4 produce called V3");
        assert!(main.produce_block_v3_calls().is_empty(), "V4 produce called V3 on the main pool");
    }

    /// Production path: adapter forwards `produce_block_v4` onto BnManager (POST /eth/v4/...).
    #[tokio::test]
    async fn test_produce_block_v4_forwards_to_bn_manager() {
        let server = MockServer::start().await;
        let slot = 42u64;
        let builder_config =
            BuilderConfig { min_bid: 10_000_000, builder_boost_factor: 50, builders: Vec::new() };

        Mock::given(method("POST"))
            .and(path("/eth/v4/validator/blocks/42"))
            .and(body_json(&builder_config))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Eth-Consensus-Version", "gloas")
                    .insert_header("Eth-Execution-Payload-Blinded", "false")
                    .insert_header("Eth-Execution-Payload-Value", "4242")
                    .insert_header(HEADER_ETH_EXECUTION_PAYLOAD_INCLUDED, "true")
                    .set_body_string(
                        r#"{"data":{"slot":"42","proposer_index":"0","parent_root":"0x00","state_root":"0x00","body":{}}}"#,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/42"))
            .respond_with(block_response_template("v3-should-not-be-hit"))
            .expect(0)
            .mount(&server)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![server.uri()])).expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));

        let produced = adapter
            .produce_block_v4(slot, "0xrandao", None, &builder_config)
            .await
            .expect("produce_block_v4");
        assert_eq!(produced.execution_payload_value.as_deref(), Some("4242"));
        assert_eq!(produced.consensus_version, "gloas");
        assert!(produced.payload_included);
    }

    /// Production path: adapter echoes produce-time builder URL on publish.
    #[tokio::test]
    async fn test_publish_block_echoes_builder_url() {
        let server = MockServer::start().await;
        let builder = "https://builder.example.com/v1?cluster=a";

        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .and(wiremock::matchers::header(HEADER_ETH_BUILDER_URL, builder))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![server.uri()])).expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));
        adapter
            .publish_block(&sample_signed_block(), "deneb", Some(builder))
            .await
            .expect("publish_block");

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let echoed = requests[0]
            .headers
            .get(HEADER_ETH_BUILDER_URL)
            .expect("Eth-Builder-Url header must be present");
        assert_eq!(echoed.to_str().unwrap(), builder);
    }

    /// Production path: no builder-URL header when produce omitted it.
    #[tokio::test]
    async fn test_publish_block_omits_builder_url_when_none() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![server.uri()])).expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));
        adapter.publish_block(&sample_signed_block(), "deneb", None).await.expect("publish_block");

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].headers.get(HEADER_ETH_BUILDER_URL).is_none(),
            "must not send {HEADER_ETH_BUILDER_URL} when builder_url is None"
        );
    }

    /// Production path: adapter echoes produce-time builder URL on SSZ publish.
    #[tokio::test]
    async fn test_publish_block_ssz_echoes_builder_url() {
        let server = MockServer::start().await;
        let builder = "https://relay.example/ssz";
        let ssz_bytes = vec![0x01, 0x02, 0x03];

        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .and(wiremock::matchers::header(HEADER_ETH_BUILDER_URL, builder))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![server.uri()])).expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));
        adapter
            .publish_block_ssz(&ssz_bytes, "deneb", false, Some(builder))
            .await
            .expect("publish_block_ssz");

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let echoed = requests[0]
            .headers
            .get(HEADER_ETH_BUILDER_URL)
            .expect("Eth-Builder-Url header must be present");
        assert_eq!(echoed.to_str().unwrap(), builder);
    }

    /// Production path: SSZ publish sends no builder-URL header when produce omitted it.
    #[tokio::test]
    async fn test_publish_block_ssz_omits_builder_url_when_none() {
        let server = MockServer::start().await;
        let ssz_bytes = vec![0x01, 0x02, 0x03];

        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![server.uri()])).expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));
        adapter
            .publish_block_ssz(&ssz_bytes, "deneb", false, None)
            .await
            .expect("publish_block_ssz");

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].headers.get(HEADER_ETH_BUILDER_URL).is_none(),
            "must not send {HEADER_ETH_BUILDER_URL} when builder_url is None"
        );
    }

    /// Production path: envelope publish uses block-publish policy, never produce failover.
    #[tokio::test]
    async fn test_publish_execution_payload_envelope_forwards_and_not_production_failover() {
        let primary = MockServer::start().await;
        let secondary = MockServer::start().await;
        let envelope = WireBody::Json(serde_json::json!({"message": {}, "signature": "0xaa"}));
        let blobs = WireBody::Json(serde_json::json!(["0xbb"]));
        let proofs = WireBody::Json(serde_json::json!(["0xaa"]));

        let (primary_tx, primary_rx) = std::sync::mpsc::channel();
        let (secondary_tx, secondary_rx) = std::sync::mpsc::channel();
        Mock::given(method("POST"))
            .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
            .respond_with(rvc_test_support::SignalOnReceipt::new(
                ResponseTemplate::new(400).set_body_string("bad envelope"),
                primary_tx,
            ))
            .expect(1)
            .mount(&primary)
            .await;
        Mock::given(method("POST"))
            .and(path(PUBLISH_EXECUTION_PAYLOAD_ENVELOPES_PATH))
            .respond_with(rvc_test_support::SignalOnReceipt::new(
                ResponseTemplate::new(200),
                secondary_tx,
            ))
            .expect(1)
            .mount(&secondary)
            .await;
        Mock::given(method("POST"))
            .and(path("/eth/v4/validator/blocks/1"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&primary)
            .await;

        let manager = BnManager::new(BnManagerConfig::new(vec![primary.uri(), secondary.uri()]))
            .expect("BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));
        adapter
            .publish_execution_payload_envelope(&envelope, &blobs, &proofs, "gloas", None)
            .await
            .expect("broadcast/submit succeeds if any BN accepts");
        tokio::time::timeout(
            std::time::Duration::from_secs(12),
            tokio::task::spawn_blocking(move || {
                primary_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("primary envelope");
                secondary_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("secondary envelope");
            }),
        )
        .await
        .expect("envelope publish wait hung")
        .expect("envelope publish wait");

        let primary_reqs = primary.received_requests().await.unwrap();
        let secondary_reqs = secondary.received_requests().await.unwrap();
        assert_eq!(primary_reqs.len(), 1, "broadcast hits the first BN");
        assert_eq!(secondary_reqs.len(), 1, "broadcast hits the second BN; not query_failover");
        let blob_header = secondary_reqs[0]
            .headers
            .get(HEADER_ETH_BLOB_DATA_INCLUDED)
            .expect("Eth-Blob-Data-Included");
        assert_eq!(blob_header.to_str().unwrap(), "true");
        assert_eq!(
            secondary_reqs[0].headers.get(HEADER_ETH_CONSENSUS_VERSION).unwrap().to_str().unwrap(),
            "gloas"
        );
    }

    /// Configured proposer pool is preferred: request goes to proposer endpoint,
    /// not the main-pool endpoint.
    #[tokio::test]
    async fn test_proposer_pool_used_when_configured() {
        let main = MockServer::start().await;
        let proposer = MockServer::start().await;

        // Main pool must not be contacted for block production.
        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/9"))
            .respond_with(block_response_template("main-should-not-be-hit"))
            .expect(0)
            .mount(&main)
            .await;

        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/9"))
            .respond_with(block_response_template("proposer-value"))
            .expect(1)
            .mount(&proposer)
            .await;

        let main_mgr =
            BnManager::new(BnManagerConfig::new(vec![main.uri()])).expect("main BnManager");
        let proposer_mgr =
            BnManager::new(BnManagerConfig::new(vec![proposer.uri()])).expect("proposer BnManager");
        let adapter = BeaconBlockAdapter::with_proposer(Arc::new(main_mgr), Arc::new(proposer_mgr));

        let produced = adapter
            .produce_block_v3(9, "0xrandao", None, None)
            .await
            .expect("proposer-pool produce_block_v3");
        assert_eq!(produced.execution_payload_value.as_deref(), Some("proposer-value"));
    }

    /// Pins that the adapter hop keeps all ProduceBlockResponse fields,
    /// including the SSZ pair that a field-copy can drop. Passes with the
    /// current copy and after it is deleted.
    #[tokio::test]
    async fn beacon_adapter_preserves_all_fields_for_an_ssz_response() {
        let server = MockServer::start().await;
        let ssz_payload = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

        Mock::given(method("GET"))
            .and(path("/eth/v3/validator/blocks/500"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(ssz_payload.clone(), "application/octet-stream")
                    .insert_header("Eth-Execution-Payload-Blinded", "false")
                    .insert_header("Eth-Consensus-Version", "deneb")
                    .insert_header("Eth-Execution-Payload-Value", "99999"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let manager =
            BnManager::new(BnManagerConfig::new(vec![server.uri()])).expect("ssz BnManager");
        let adapter = BeaconBlockAdapter::new(Arc::new(manager));

        let produced = adapter
            .produce_block_v3(500, "0xrandao", None, None)
            .await
            .expect("ssz produce_block_v3");

        assert_eq!(produced.data, serde_json::Value::Null);
        assert!(!produced.is_blinded);
        assert_eq!(produced.consensus_version, "deneb");
        assert_eq!(produced.execution_payload_value.as_deref(), Some("99999"));
        assert!(produced.is_ssz);
        assert_eq!(produced.ssz_bytes.as_deref(), Some(ssz_payload.as_slice()));
        assert!(!produced.payload_included);
        assert!(produced.builder_url.is_none());
        assert!(produced.consensus_block_value.is_none());
    }

    fn electra_signed_block_contents() -> SignedBlockContentsJson {
        let signed = SignedBeaconBlock {
            message: eth_types::external_vector_electra_block(),
            signature: vec![0xaa; eth_types::SIGNATURE_BYTES_LEN],
        };
        SignedBlockContentsJson::from_signed_block(
            &signed,
            vec![vec![0x11; 48]],
            vec![vec![0x22; 8]],
            eth_types::BodyForkLayout::Electra,
        )
        .expect("electra body encodes")
    }

    /// Blocks topic off, so a 503 on BN-1 must fail over instead of broadcasting.
    #[tokio::test]
    async fn publish_block_contents_reaches_a_healthy_bn_when_the_first_is_down() {
        let primary = MockServer::start().await;
        let secondary = MockServer::start().await;
        let contents = electra_signed_block_contents();

        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .respond_with(ResponseTemplate::new(503).set_body_string("down"))
            .expect(1)
            .mount(&primary)
            .await;
        Mock::given(method("POST"))
            .and(path("/eth/v2/beacon/blocks"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&secondary)
            .await;

        let mut config = BnManagerConfig::new(vec![primary.uri(), secondary.uri()]);
        config.broadcast_topics.blocks = false;
        let manager = Arc::new(BnManager::new(config).expect("BnManager"));
        let adapter = BeaconBlockAdapter::new(manager.clone());

        adapter
            .publish_block_contents(&contents, "electra", None)
            .await
            .expect("failover publish_block_contents");

        let primary_reqs = primary.received_requests().await.unwrap();
        let secondary_reqs = secondary.received_requests().await.unwrap();
        assert_eq!(primary_reqs.len(), 1, "BN-1 is attempted once");
        assert_eq!(secondary_reqs.len(), 1, "healthy BN receives exactly one POST");
        let body: serde_json::Value =
            serde_json::from_slice(&secondary_reqs[0].body).expect("json body");
        let expected = serde_json::to_value(&contents).expect("serialize contents");
        assert_eq!(body, expected);
        assert!(body["signed_block"].is_object(), "{body}");
        assert!(
            body["kzg_proofs"].is_array() && !body["kzg_proofs"].as_array().unwrap().is_empty()
        );
        assert!(body["blobs"].is_array() && !body["blobs"].as_array().unwrap().is_empty());

        let trackers = manager.health_trackers().read().await;
        assert_eq!(trackers[0].endpoint(), primary.uri());
        assert!(trackers[0].error_rate() > 0.0, "BN-1's health tracker must record the 503");
    }

    /// #771 (RSA P3-1): a block publish keeps the kind of its beacon error.
    ///
    /// An admission error and a VC-side parse error must stay apart from a
    /// beacon-node error. The block service counts only the last as a
    /// builder miss.
    #[tokio::test]
    async fn a_block_publish_keeps_admission_and_parse_errors_apart_from_beacon_errors() {
        type Kind = fn(&BlockServiceError) -> bool;
        let cases: [(fn() -> beacon::BeaconError, Kind); 4] = [
            (
                || beacon::BeaconError::NoAdmittedNode,
                |e| matches!(e, BlockServiceError::Admission(_)),
            ),
            (
                || beacon::BeaconError::RevokedInFlight,
                |e| matches!(e, BlockServiceError::Admission(_)),
            ),
            (
                || beacon::BeaconError::ParseError("encode signed block".into()),
                |e| matches!(e, BlockServiceError::Parse(_)),
            ),
            (
                || beacon::BeaconError::HttpError("relay hung up".into()),
                |e| matches!(e, BlockServiceError::Beacon(_)),
            ),
        ];
        let blinded = SignedBlindedBeaconBlock {
            message: eth_types::external_vector_deneb_blinded_block(),
            signature: vec![0xaa; 96],
        };
        for (error, expected) in cases {
            let mock = MockBeaconNodeClient::new()
                .with_publish_block(move |_, _, _| Err(error()))
                .with_publish_blinded_block(move |_, _| Err(error()))
                .with_publish_block_ssz(move |_, _, _, _| Err(error()))
                .with_publish_block_contents(move |_, _, _| Err(error()));
            let adapter = BeaconBlockAdapter::new(Arc::new(mock));
            let results = [
                adapter.publish_block(&sample_signed_block(), "deneb", None).await,
                adapter.publish_blinded_block(&blinded, "deneb").await,
                adapter.publish_block_ssz(&[0u8; 4], "deneb", true, None).await,
                adapter
                    .publish_block_contents(&electra_signed_block_contents(), "electra", None)
                    .await,
            ];
            for (method, result) in ["block", "blinded", "ssz", "contents"].iter().zip(results) {
                let err = result.expect_err("publish fails");
                assert!(expected(&err), "{method}: {:?} became {err:?}", error());
            }
        }
    }
}

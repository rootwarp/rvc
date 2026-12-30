//! The embedded descriptor set covers every proto package and every service the bindings expose.

use ethswarm_proto::{FILE_DESCRIPTOR_SET, SERVICE_PACKAGES};
use prost::Message;
use prost_types::FileDescriptorSet;

fn descriptor() -> FileDescriptorSet {
    FileDescriptorSet::decode(FILE_DESCRIPTOR_SET).expect("descriptor set decodes")
}

#[test]
fn every_service_package_has_at_least_one_service() {
    let set = descriptor();
    for package in SERVICE_PACKAGES {
        let services: usize =
            set.file.iter().filter(|f| f.package() == package).map(|f| f.service.len()).sum();
        assert!(services > 0, "{package} has no service in the descriptor set");
    }
}

#[test]
fn every_proto_file_is_compiled() {
    let set = descriptor();
    let mut names: Vec<&str> = set.file.iter().map(|f| f.name()).collect();
    names.sort_unstable();
    let mut on_disk: Vec<String> = Vec::new();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../proto");
    assert!(root.join("ethswarm").is_dir(), "proto root {} must contain ethswarm/", root.display());
    for pkg in std::fs::read_dir(root.join("ethswarm")).unwrap() {
        let v1 = pkg.unwrap().path().join("v1");
        for file in std::fs::read_dir(&v1).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|e| e == "proto") {
                let rel = path.strip_prefix(&root).unwrap();
                on_disk.push(rel.to_string_lossy().into_owned());
            }
        }
    }
    on_disk.sort_unstable();
    assert_eq!(names, on_disk, "build.rs PROTOS must list every .proto file");
}

#[test]
fn generated_clients_and_servers_exist_for_each_service() {
    use ethswarm_proto::{api, chain, discv5, engine, p2p, store, sync, verify};
    let names = [
        <api::api_service_server::ApiServiceServer<()> as tonic::server::NamedService>::NAME,
        <chain::import_service_server::ImportServiceServer<()> as tonic::server::NamedService>::NAME,
        <store::store_service_server::StoreServiceServer<()> as tonic::server::NamedService>::NAME,
        <engine::engine_service_server::EngineServiceServer<()> as tonic::server::NamedService>::NAME,
        <p2p::network_service_server::NetworkServiceServer<()> as tonic::server::NamedService>::NAME,
        <discv5::discovery_service_server::DiscoveryServiceServer<()> as tonic::server::NamedService>::NAME,
        <sync::sync_service_server::SyncServiceServer<()> as tonic::server::NamedService>::NAME,
        <verify::verify_service_server::VerifyServiceServer<()> as tonic::server::NamedService>::NAME,
    ];
    assert_eq!(names[0], "ethswarm.api.v1.ApiService");
    assert_eq!(names[7], "ethswarm.verify.v1.VerifyService");
}

#[test]
fn previous_justified_is_field_9_and_absent_from_an_older_server() {
    use ethswarm_proto::chain::GetStateSummaryResponse;
    use ethswarm_proto::common::Checkpoint;
    let summary = GetStateSummaryResponse {
        previous_justified: Some(Checkpoint { epoch: 7, root: Vec::new() }),
        ..Default::default()
    };
    // Tag 9 with wire type 2, then a 2-byte Checkpoint: epoch (1) is 7.
    let bytes = [0x4a, 2, 0x08, 7];
    assert_eq!(summary.encode_to_vec(), bytes);
    assert_eq!(GetStateSummaryResponse::decode(&bytes[..]).unwrap(), summary);
    assert_eq!(GetStateSummaryResponse::decode(&[][..]).unwrap().previous_justified, None);
}

#[test]
fn head_payload_status_has_explicit_presence_and_stable_wire_values() {
    use ethswarm_proto::chain::{GetStateSummaryResponse, HeadPayloadStatus};
    let absent = GetStateSummaryResponse::default();
    assert_eq!(
        GetStateSummaryResponse::decode(absent.encode_to_vec().as_slice()).unwrap().payload_status,
        None
    );
    assert_eq!(HeadPayloadStatus::Unspecified as i32, 0);
    assert_eq!(HeadPayloadStatus::Empty as i32, 1);
    assert_eq!(HeadPayloadStatus::Full as i32, 2);
    for status in [HeadPayloadStatus::Empty, HeadPayloadStatus::Full] {
        let value =
            GetStateSummaryResponse { payload_status: Some(status as i32), ..Default::default() };
        assert_eq!(
            GetStateSummaryResponse::decode(value.encode_to_vec().as_slice())
                .unwrap()
                .payload_status,
            Some(status as i32)
        );
    }
}

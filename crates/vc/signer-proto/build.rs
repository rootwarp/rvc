fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root =
        repo_root::workspace_root_from(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("workspace Cargo.toml")
            .join("proto");

    // Sole workspace compilation of signer.v2.proto (RF3-14).
    // Unrelated protos keep their own build scripts (see crates/vc/rvc).
    let proto_v2 = proto_root.join("signer.v2.proto");

    tonic_prost_build::configure()
        .build_server(cfg!(feature = "server"))
        .build_client(cfg!(feature = "client"))
        .compile_protos(&[proto_v2], &[proto_root])?;

    Ok(())
}

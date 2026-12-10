# Dependency acceptance record

This file records crates.io releases that the team accepted on purpose after a review. It also
records the dependency-graph changes and the advisory debt that a review found next to them.

`scripts/tests/test_dependency_acceptance.py` compares each row of the table below with
`Cargo.lock`. The test fails when `Cargo.lock` changes the version, the checksum, the source or the
dependency edges of an accepted crate, or adds a second release of it. Vet the change first. Then
update its row and its review notes in the same pull request.

Each non-blank line of the Accepted releases section must be a table line that starts with `|`.
Each row of the table must parse, or the test fails:

- Crate: the crate name in backticks.
- Version: a SemVer version, with an optional prerelease and build part, as in `Cargo.lock`.
- Checksum: 64 lowercase hexadecimal digits in backticks.
- Dependencies and Dependents: crate names in backticks, separated by commas, or `none`. The test
  compares names only. Dependencies are the `dependencies` of the release in `Cargo.lock`.
  Dependents are the `Cargo.lock` packages that depend on the release, for all targets and kinds.
- Added by: not blank.
- Reviewed: a date (`YYYY-MM-DD`), then optional text.

The repository does not use cargo-vet. This record holds the source review in place of a
cargo-vet attestation. CI also runs `cargo audit` and `cargo deny check advisories bans sources`.
These checks fail on a yanked crate and on a source that is not the crates.io registry.

## Accepted releases

| Crate | Version | `Cargo.lock` checksum (SHA-256 of the `.crate` file) | Dependencies | Dependents | Added by | Reviewed |
|---|---|---|---|---|---|---|
| `sqlite-wasm-rs` | 0.6.3 | `a6cd504cecbfe7eef649988840f9a6cb768d11085efec138f8e99f160632d867` | `cc`, `rsqlite-vfs` | `rusqlite` | #979 | 2026-12-05 (#981) |
| `rsqlite-vfs` | 0.2.0 | `353b74f9810d5b085b6c42c9d86a5f0fdb795553235cdd48753b32e3809d18a7` | `thiserror` | `sqlite-wasm-rs` | #979 | 2026-12-05 (#981) |

## sqlite-wasm-rs 0.6.3 and rsqlite-vfs 0.2.0

**Why they are in `Cargo.lock`.** #979 moved rusqlite from 0.32 to 0.41 to fix
RUSTSEC-2026-0459. The default feature `ffi-sqlite-wasm-rs` of rusqlite 0.41.1 adds sqlite-wasm-rs
only for `cfg(all(target_family = "wasm", target_os = "unknown"))`. sqlite-wasm-rs 0.6.3 depends
on rsqlite-vfs 0.2.0.

**Publication.** The RSA review of #979 found these facts on crates.io:

- sqlite-wasm-rs 0.6.3 was published on 2026-11-10 12:02:33 KST.
- rsqlite-vfs 0.2.0 was published on 2026-09-21 01:38:14 KST.
- Both crates have one current owner, Spxg (Noz Wu), and declare the repository
  https://github.com/Spxg/sqlite-wasm-rs.

A new release is not evidence of a compromise. The current owner and URL do not prove who owned
the crate in the past. They also do not prove that the registry bytes agree with an upstream tag.

**Native build graph.** The shipped binaries do not compile these crates. For each target below,
this command prints nothing, and the same command for `rsqlite-vfs@0.2.0` prints nothing:

```bash
cargo tree --locked -i sqlite-wasm-rs@0.6.3 --workspace --all-features -e all --target <target>
```

- `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (the release images)
- `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`

For `wasm32-unknown-unknown`, the path is sqlite-wasm-rs -> rusqlite. Then rusqlite goes to
rvc-slashing (a normal and a dev-dependency) and to rvc (a dev-dependency only,
`crates/vc/rvc/Cargo.toml`). The workspace does not build or test a wasm target. This record does not
certify a wasm build.

**Source review.** The review read the `.crate` files in the local cargo registry. The SHA-256 of
each `.crate` file is equal to its checksum in `Cargo.lock`.

- The `build.rs` of sqlite-wasm-rs compiles the packaged SQLite amalgamation and its C shims with
  `cc`. It reads three environment variables: `SQLITE_WASM_RS_FLAGS` (more `-D` and `-U` flags),
  `SQLITE_WASM_RS_SOURCE_DIR` (a different amalgamation) and `SQLITE_WASM_RS_UPDATE_BINDGEN`. It
  does not start a process and does not use the network. Only with the `bindgen` feature, it
  writes bindings to `OUT_DIR` and can copy them into its own `src/bindings`.
- The packaged `sqlite3/sqlite3.c` is SQLite 3.54.1. Its SHA-256,
  `0c657666d819f261cc4007526ad57e1669de9949df7a8ea847aa284a2bf0ee52`, is equal to the SHA-256 of
  the `sqlite3.c` in libsqlite3-sys 0.39.1, which the native build compiles.
- `Cargo.lock` gives sqlite-wasm-rs two dependencies: `cc` and `rsqlite-vfs`. The optional
  `bindgen`, `sqlcipher-src`, `sqlite3mc-src`, `wasm-bindgen` and `js-sys` dependencies are off.
  rusqlite enables `sqlite-wasm-rs/bindgen` only through its `buildtime_bindgen` feature.
- The workspace dependency `rusqlite = { version = "0.41", features = ["bundled"] }` keeps the
  default features of rusqlite on. Thus rusqlite has `cache` and `ffi-sqlite-wasm-rs` (its
  defaults) and `bundled`. `ffi-sqlite-wasm-rs` is the feature that puts sqlite-wasm-rs in
  `Cargo.lock`. No workspace crate enables `buildtime_bindgen`.
- rsqlite-vfs 0.2.0 has no build script. Its one normal dependency is thiserror, with default
  features off. It has `unsafe` code for the SQLite VFS interface, as an FFI crate must.

**Decision.** Accept both releases. No cooldown pin. sqlite-wasm-rs 0.6.2 was not vetted, and this
record does not endorse it.

**Vet again when** the test above fails, when a workspace crate enables the rusqlite
`buildtime_bindgen` feature, or when the workspace starts to build a wasm target.

## Native build-graph changes of #979

The `Cargo.lock` of #979 also changed crates that the native build compiles. These numbers compare
the `[[package]]` entries of the base `ff92c134` and the #979 head `edef91ed`, keyed by name and
version. Develop has the same change as `b1b0b387`.

- Packages: 621 -> 622. 7 releases removed, 8 releases added.
- Six crates changed version: hashbrown 0.14.5 -> 0.17.1, hashlink 0.9.1 -> 0.12.2,
  libsqlite3-sys 0.30.1 -> 0.39.1, rusqlite 0.32.1 -> 0.41.1, thiserror 2.0.18 -> 2.0.21 and
  thiserror-impl 2.0.18 -> 2.0.21. ahash 0.8.12 was removed. sqlite-wasm-rs 0.6.3 and
  rsqlite-vfs 0.2.0 were added.
- **Proc-macro parser.** thiserror-impl 2.0.21 depends on syn 3.0.6. thiserror-impl 2.0.18
  depended on syn 2.0.117. Both syn releases were already in `Cargo.lock`, but each thiserror 2
  `#[derive(Error)]` in the native build now goes through syn 3. thiserror 1.0.69 (through
  asn1-rs, jni and x509-parser) did not change: thiserror-impl 1.0.69 still builds with
  syn 2.0.117. This change is in the compiler step, not in the shipped code.
- **thiserror-impl source inspection.** The SHA-256 of each `.crate` file in the local cargo
  registry is equal to its `Cargo.lock` checksum: 2.0.18 `ebc4ee7f…` (base) and 2.0.21
  `fe519792…`. The diff from 2.0.18 to 2.0.21 changes:
  - `Cargo.toml`: syn `2.0.87` -> `3`, and `rust-version` 1.68 -> 1.77;
  - `src/attr.rs`: the `#[error(...)]` format-argument parser no longer reads a `>` that closes a
    turbofish (`::<...>`) as an operator that starts a new expression;
  - `src/expand.rs`: the generated `From` impls get `#[allow(clippy::redundant_field_names)]`;
  - `map_or(false, ...)` -> `is_some_and(...)` in `src/expand.rs`, `src/prop.rs` and
    `src/valid.rs`.

  2.0.21 has no build script (`build = false`). Its source does not use `std::fs`, `std::net`,
  `std::process`, `std::env`, `include_str!` or `include_bytes!`.
- 40 entries kept their version but changed a dependency edge:
  - thiserror 2.0.18 -> 2.0.21 in 32 entries: beacon, 19 rvc workspace crates, google-cloud-auth,
    google-cloud-gax, google-cloud-gax-internal, google-cloud-wkt, opentelemetry,
    opentelemetry-otlp, opentelemetry_sdk, prometheus, quinn, quinn-proto, simple_asn1 and
    tracing-appender.
  - socket2 0.5.10 -> 0.6.3 in hyper-util 0.1.20, quinn 0.11.9 and quinn-udp 0.5.14.
  - windows-sys 0.52.0 -> 0.61.2 in errno, is-terminal, rustix, rustls-platform-verifier, tempfile
    and winapi-util. These edges apply only to Windows.
- No package that is in both lock files changed its checksum.

#979 changed no Rust source. The native test suite passed on #979, and CI runs it on each pull
request.

## Advisory debt next to #979

The RSA review of #979 ran `cargo audit` without `.cargo/audit.toml`. #979 added no finding. Its
head kept these findings of the base, and lost only RUSTSEC-2026-0459, which #979 fixed:

- RUSTSEC-2026-0387: crypto-bigint 0.5.5 and 0.6.1, timing variability. The fix is >= 0.7.6.
- Unmaintained: derivative 2.2.0 (RUSTSEC-2024-0388), paste 1.0.15 (RUSTSEC-2024-0436),
  pin-utils 0.1.0 (RUSTSEC-2026-0441), rustls-pemfile 2.2.0 (RUSTSEC-2025-0134) and
  unsafe-libyaml 0.2.11 (RUSTSEC-2024-0449).

pin-utils left `Cargo.lock` with the hyper 1.13.0 update (#963), and its ignore was removed. The
other advisories are still ignored. `deny.toml` and `.cargo/audit.toml` give the reason and the
review date of each ignore, and `scripts/tests/test_advisory_policy.py` keeps the two files equal.

An ignore makes the gate pass. It does not remove the risk. Fix each advisory in its own reviewed
change, not in a broad dependency update. The crypto-bigint fix needs a coordinated upgrade of
elliptic-curve, vsss-rs and bls12_381_plus to releases that use crypto-bigint 0.7.6 or later.

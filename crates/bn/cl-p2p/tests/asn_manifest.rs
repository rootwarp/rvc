//! The pin of the prefix-to-AS table (`testing/asn/manifest.toml`), and lookups in the real table
//! when `testing/asn/fetch-pfx2as.sh` has fetched it. Nothing here uses the network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cl_p2p::peers::ip_asn::{AsnTable, AsnTableError, MAX_TABLE_BYTES};
use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Names a fetched table that is not at the default place. The file must then exist.
const SNAPSHOT_PATH: &str = "RVC_ASN_SNAPSHOT_PATH";

/// Known prefixes of public resolvers, and the AS that announces each.
const KNOWN: [(&str, u32); 5] = [
    ("1.1.1.1", 13_335),
    ("8.8.8.8", 15_169),
    ("9.9.9.9", 19_281),
    ("2606:4700:4700::1111", 13_335),
    ("2001:4860:4860::8888", 15_169),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    table: Table,
    archive: Vec<Archive>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    date: String,
    source: String,
    terms: String,
    citation: String,
    sha256: String,
    bytes: u64,
    max_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    family: String,
    url: String,
    sha256: String,
    max_bytes: u64,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn manifest() -> Manifest {
    let text = std::fs::read_to_string(root().join("testing/asn/manifest.toml")).unwrap();
    toml::from_str(&text).unwrap()
}

fn sha256(hex: &str) -> [u8; 32] {
    let bytes = data_encoding::HEXLOWER.decode(hex.as_bytes());
    let bytes = bytes.unwrap_or_else(|e| panic!("sha256 {hex:?}: {e}"));
    bytes.try_into().expect("64 hex digits")
}

/// The fetched table, if there is one.
fn snapshot() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(SNAPSHOT_PATH) {
        return Some(path.into());
    }
    let path = root().join("target/asn/routeviews.pfx2as");
    path.exists().then_some(path)
}

#[test]
fn the_manifest_pins_the_table_and_its_archives() {
    let Manifest { table, archive } = manifest();
    assert_ne!(sha256(&table.sha256), [0; 32]);
    assert!(table.bytes > 0 && table.bytes <= table.max_bytes);
    assert!(table.max_bytes <= MAX_TABLE_BYTES);

    let day = table.date.replace('-', "");
    assert!(day.len() == 8 && day.bytes().all(|b| b.is_ascii_digit()));
    let families = [
        ("ipv4", "routeviews-prefix2as", "rv2"),
        ("ipv6", "routeviews6-prefix2as", "rv6"),
    ];
    assert_eq!(archive.len(), families.len());
    for (archive, (family, dataset, collector)) in archive.iter().zip(families) {
        assert_eq!(archive.family, family, "the join order is IPv4, then IPv6");
        assert_ne!(sha256(&archive.sha256), [0; 32]);
        assert!((1..=table.max_bytes).contains(&archive.max_bytes));
        let (year, month) = (&day[..4], &day[4..6]);
        let start = format!(
            "https://publicdata.caida.org/datasets/routing/{dataset}/{year}/{month}/routeviews-{collector}-{day}-"
        );
        let url = &archive.url;
        assert!(url.starts_with(&start), "{url}: want {start}");
        assert!(url.ends_with(".pfx2as.gz"), "{url}");
    }
}

#[test]
fn the_manifest_cites_caida() {
    let Table {
        date,
        source,
        terms,
        citation,
        ..
    } = manifest().table;
    assert_eq!(
        citation,
        format!(
            "The CAIDA UCSD Routeviews Prefix to AS mappings Dataset for IPv4 and IPv6 - {date}, \
             https://catalog.caida.org/dataset/routeviews_prefix2as"
        )
    );
    assert!(source.contains("CAIDA"), "{source}");
    assert_eq!(terms, "https://www.caida.org/about/legal/aua/public_aua/");
}

/// The real table holds known prefixes, and another sha256 refuses it. Without a fetched table there
/// is nothing to check, because the terms of CAIDA keep the data out of the repository.
#[test]
fn the_fetched_table_gives_known_asns() {
    let Some(path) = snapshot() else {
        eprintln!("skipped: no table. Run testing/asn/fetch-pfx2as.sh, or set {SNAPSHOT_PATH}");
        return;
    };
    let pinned = manifest().table;
    let digest = sha256(&pinned.sha256);
    let table = AsnTable::load(&path, &digest).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), pinned.bytes);
    for (ip, asn) in KNOWN {
        assert_eq!(table.asn(ip.parse::<IpAddr>().unwrap()), Some(asn), "{ip}");
        println!("{ip} -> AS{asn}");
    }
    println!("{table:?}");

    let mut wrong = digest;
    wrong[31] ^= 1;
    let err = AsnTable::load(&path, &wrong).unwrap_err();
    assert!(matches!(err, AsnTableError::Digest), "{err}");
}

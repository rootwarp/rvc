use super::*;
use crate::fixtures::{devnet, now_ms, FixtureChain, SPEC};
use cl_discv5::subnet_query::SubnetQuery;

fn fork() -> ForkFields {
    devnet().fork_fields(now_ms()).unwrap()
}

/// A loopback record with these `attnets`; `cgc` is the raw value, `None` for no field.
fn record(attnets: u64, cgc: Option<&[u8]>) -> Enr {
    let key = CombinedKey::generate_secp256k1();
    let addr = LocalAddr::new(Ipv4Addr::LOCALHOST);
    let mut enr = build_local_enr(&key, &fork(), 4, &addr).unwrap();
    enr.insert("attnets", &attnets.to_le_bytes().as_slice(), &key)
        .unwrap();
    match cgc {
        Some(cgc) => drop(enr.insert("cgc", &cgc, &key).unwrap()),
        None => {
            let none = std::iter::empty::<(&str, &[u8])>();
            enr.remove_insert(std::iter::once("cgc"), none, &key)
                .unwrap();
        }
    }
    enr
}

fn custody(enr: &Enr, cgc: u64) -> Vec<u8> {
    let columns = das::custody_columns(U256::from_be_bytes(enr.node_id().raw()), cgc).unwrap();
    columns
        .into_iter()
        .map(|c| u8::try_from(c).unwrap())
        .collect()
}

fn query(attnets: &[u8], columns: &[u8]) -> Query {
    Query {
        attnets: attnets.to_vec(),
        columns: columns.to_vec(),
        min: 1,
    }
}

fn all_columns() -> Vec<u8> {
    (0..128).collect()
}

/// The failed lines of an answer of `records` to `query`, and how many records matched.
fn judged(query: &Query, records: &[&Enr]) -> (Vec<String>, usize) {
    let texts: Vec<String> = records.iter().map(|enr| enr.to_base64()).collect();
    let mut check = Check::new(NAME);
    let matching = judge_answer(query, &texts, &mut check).len();
    let failed = check.lines().iter().filter(|l| !l.pass);
    (failed.map(|l| l.detail.clone()).collect(), matching)
}

#[test]
fn a_record_that_serves_nothing_wanted_fails_the_predicate() {
    let (good, stray) = (record(0b11, Some(&[4])), record(0b100, Some(&[4])));
    let wanted = query(&[0, 1], &[]);
    assert_eq!(judged(&wanted, &[&good]), (vec![], 1));
    let (failed, matching) = judged(&wanted, &[&good, &stray]);
    assert_eq!(matching, 1);
    assert_eq!(failed.len(), 2, "{failed:#?}");
    assert!(
        failed[0].contains(&hex0x(&stray.node_id().raw())),
        "{failed:#?}"
    );
    assert!(
        failed[1].contains("predicate: 2 candidates, 1 non-matching"),
        "{failed:#?}"
    );
}

/// No `cgc` is the 4 of `CUSTODY_REQUIREMENT`; an empty one is 0, so no column at all.
#[test]
fn a_missing_cgc_is_four_and_an_empty_one_is_zero() {
    let missing = record(0, None);
    let judged_missing = Judged::of(&query(&[], &all_columns()), &missing.to_base64()).unwrap();
    assert_eq!(judged_missing.cgc, None);
    assert_eq!(judged_missing.matched_columns, custody(&missing, 4));
    assert_eq!(judged_missing.overlap(), 4);
    assert!(judged_missing.to_string().contains("cgc 4 (no field)"));

    let empty = record(1, Some(&[]));
    let judged_empty = Judged::of(&query(&[0], &all_columns()), &empty.to_base64()).unwrap();
    assert_eq!(judged_empty.cgc, Some(0));
    assert_eq!(
        (judged_empty.matched_columns.len(), judged_empty.overlap()),
        (0, 1)
    );
    assert!(judged_empty.to_string().contains("cgc 0 (empty field)"));
    assert_eq!(judged(&query(&[], &custody(&empty, 4)), &[&empty]).1, 0);
}

#[test]
fn a_record_that_does_not_decode_fails() {
    let over = record(1, Some(&[129]));
    let (failed, matching) = judged(&query(&[0], &[]), &[&over]);
    assert_eq!((failed.len(), matching), (2, 0), "{failed:#?}");
    let mut check = Check::new(NAME);
    assert!(judge_answer(&query(&[0], &[]), &[String::new()], &mut check).is_empty());
    assert!(!check.passed());
}

#[test]
fn the_overlap_must_never_increase() {
    let (three, two, one) = (
        record(0b111, Some(&[4])),
        record(0b11, Some(&[4])),
        record(0b1, Some(&[4])),
    );
    let tied = record(0b110, Some(&[4]));
    let wanted = query(&[0, 1, 2], &[]);
    for ranked in [&[&three, &two, &tied, &one][..], &[&three], &[]] {
        assert_eq!(judged(&wanted, ranked), (vec![], ranked.len()));
    }
    let (failed, matching) = judged(&wanted, &[&three, &one, &two]);
    assert_eq!((failed.len(), matching), (1, 3), "{failed:#?}");
    assert!(failed[0].contains("ranking: candidate 3 "), "{failed:#?}");
    assert!(failed[0].contains("[3, 1, 2]"), "{failed:#?}");
}

/// What this module reads from a record is what the query of cl-discv5 counts.
#[test]
fn the_overlap_is_the_coverage_of_cl_discv5() {
    for cgc in [
        None,
        Some(&[][..]),
        Some(&[2]),
        Some(&[4]),
        Some(&[8]),
        Some(&[128]),
    ] {
        let enr = record(0x8000_0000_0000_0021, cgc);
        let wanted = query(&[0, 4, 5, 63], &(0..64).collect::<Vec<u8>>());
        let request = pb::FindPeersRequest {
            attnets: vec![0, 4, 5, 63],
            custody_columns: (0..64).collect(),
            target: 1,
            ..Default::default()
        };
        let (theirs, _) = SubnetQuery::parse(&request, [0; 4]).unwrap();
        let ours = Judged::of(&wanted, &enr.to_base64()).unwrap();
        assert_eq!(ours.matched_attnets, [0, 5, 63]);
        assert_eq!(ours.overlap(), theirs.coverage(&enr) as usize, "{cgc:?}");
    }
}

fn args(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn arguments() {
    let enr = record(0, Some(&[4])).to_base64();
    let boot = format!("--bootnode {enr}");
    let parsed = parse(&args(&format!("{boot} --attnets 2,0,2 --columns 127"))).unwrap();
    assert_eq!(parsed.queries, [query(&[0, 2], &[127])]);
    assert_eq!(
        (parsed.target, parsed.deadline),
        (16, Duration::from_secs(60))
    );
    assert_eq!(parsed.mode, NetworkMode::Local);
    assert_eq!(parsed.listen, "0.0.0.0:0".parse().unwrap());
    let parsed = parse(&args(&format!(
        "{boot} --api http://127.0.0.1:5052 --api http://localhost:5053 --network hoodi \
         --network-mode public --each-column 7,3 --target 8 --deadline 30 --listen 127.0.0.1:9100"
    )))
    .unwrap();
    let column = |n| Query {
        min: 3,
        ..query(&[], &[n])
    };
    assert_eq!(parsed.queries, [column(3), column(7)]);
    assert_eq!(
        (parsed.apis.len(), parsed.network),
        (2, Some(Network::Hoodi))
    );
    assert_eq!(
        (parsed.target, parsed.deadline),
        (8, Duration::from_secs(30))
    );
    assert_eq!(parsed.mode, NetworkMode::Public);
    assert_eq!(parsed.listen, "127.0.0.1:9100".parse().unwrap());
    let socket = parse(&args(
        "--discv5-socket /s --network hoodi --columns 1 --min-peers 0",
    ));
    assert_eq!(socket.unwrap().queries[0].min, 0);

    for (bad, why) in [
        (boot.clone(), "--attnets, --columns or --each-column"),
        ("--attnets 1".into(), "give --bootnode"),
        (format!("{boot} --attnets 64"), "below 64"),
        (format!("{boot} --columns 128"), "below 128"),
        (format!("{boot} --columns 1,,2"), "below 128"),
        (format!("{boot} --columns"), "needs a value"),
        (
            format!("{boot} --each-column 1 --columns 1"),
            "--each-column goes without",
        ),
        (
            format!("{boot} --each-column 1 --min-peers 1"),
            "--each-column goes without",
        ),
        (
            format!("{boot} --columns 1 --min-per-column 1"),
            "needs --each-column",
        ),
        (format!("{boot} --columns 1 --target 0"), "from 1 to 16"),
        (format!("{boot} --columns 1 --target 17"), "from 1 to 16"),
        (
            format!("{boot} --columns 1 --target 2 --min-peers 3"),
            "more than --target",
        ),
        (format!("{boot} --columns 1 --deadline 0"), "at least 1"),
        (
            format!("{boot} --columns 1 --network-mode devnet"),
            "local or public",
        ),
        (
            format!("{boot} --columns 1 --network nowhere"),
            "unknown network",
        ),
        (format!("{boot} --columns 1 --listen x"), "IP:PORT"),
        ("--bootnode enr:-x --columns 1".into(), "not a node record"),
        ("--api https://127.0.0.1 --columns 1".into(), "--api"),
        (
            "--discv5-socket /s --columns 1".into(),
            "--api or --network",
        ),
        (
            format!("{boot} --discv5-socket /s --network hoodi --columns 1"),
            "our own",
        ),
        (
            format!("{boot} --columns 1 --bogus 1"),
            "unknown argument --bogus",
        ),
        ("http://key@host".into(), "not shown"),
    ] {
        let err = parse(&args(&bad)).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
    }
}

/// Every query of a run has a lookup, [`MAX_CONCURRENT_LOOKUPS`] at once, before the deadline, with
/// time left: 8 sampling columns too. A run with few queries has the default.
#[test]
fn the_lookups_of_all_queries_fit_in_the_deadline() {
    let run = |columns: usize, rest: &str| {
        let csv: Vec<String> = (0..columns).map(|c| c.to_string()).collect();
        let boot = record(0, None).to_base64();
        let text = format!("--bootnode {boot} --each-column {} {rest}", csv.join(","));
        parse(&args(&text)).unwrap()
    };
    for (columns, rest) in [
        (1, ""),
        (8, ""),
        (8, "--deadline 60"),
        (9, "--deadline 10"),
        (128, ""),
        (128, "--deadline 1"),
    ] {
        let args = run(columns, rest);
        assert_eq!(args.queries.len(), columns);
        let rounds = u32::try_from(columns.div_ceil(MAX_CONCURRENT_LOOKUPS)).unwrap();
        let lookups = args.query_timeout() * rounds;
        assert!(!lookups.is_zero(), "{columns} {rest}");
        assert!(lookups < args.deadline, "{columns} {rest}: {lookups:?}");
    }
    assert_eq!(run(8, "").query_timeout(), Duration::from_secs(12));
    assert_eq!(run(2, "").query_timeout(), DEFAULT_QUERY_TIMEOUT);
}

/// The bootnodes give the fork if nothing else does, so they must agree on it.
#[test]
fn bootnodes_on_two_forks_give_none() {
    let old = devnet()
        .fork_fields(u128::from(devnet().genesis().genesis_time) * 1000)
        .unwrap();
    let key = CombinedKey::generate_secp256k1();
    let addr = LocalAddr::new(Ipv4Addr::LOCALHOST);
    let off = build_local_enr(&key, &old, 4, &addr).unwrap();
    let on = record(0, None);
    assert_eq!(fork_of(&[on.clone(), record(1, None)]).unwrap(), fork());
    assert!(fork_of(&[on, off]).unwrap_err().contains("--network"));
}

/// `--api` gives the network and its node's record; another genesis is refused.
#[tokio::test]
async fn an_api_gives_the_network_and_its_node() {
    let node = record(1, Some(&[4]));
    let chain = FixtureChain::default();
    chain.with(|s| {
        s.genesis = Some((devnet().genesis(), [0, 0, 0, 1]));
        s.spec = Some(SPEC.into());
        s.identity = Some(("16Uiu2HAmPeer".into(), node.to_base64()));
    });
    let api = chain.serve().await;
    let mut args = parse(&args(&format!("--api http://{} --attnets 0", api.addr))).unwrap();
    let mut check = Check::new("setup");
    let (net, nodes) = network(&args, &mut check).await.unwrap();
    assert_eq!((net.fork, nodes), (fork(), vec![node]));
    assert_eq!(net.link.local().genesis_validators_root, [0x42; 32]);
    assert!(
        check.lines()[0].detail.contains("fixture-devnet"),
        "{check:?}"
    );
    args.network = Some(Network::Hoodi);
    let refused = network(&args, &mut check).await.err().unwrap();
    assert!(
        refused.contains("genesis is not that of the network"),
        "{refused}"
    );
}

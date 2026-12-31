//! `storage-gate`: replays an exported Hoodi slice through a cl-chain process, and measures the block
//! import, its write transaction and the commits of the columns (issue #1568). The `README.md` of
//! this crate has the commands.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod driver;
#[allow(dead_code)]
#[path = "../../../../bn/cl-chain/tests/support/el.rs"]
mod el;
#[allow(dead_code)]
#[path = "../../../../bn/cl-chain/tests/support/host.rs"]
mod host;
mod load;
#[allow(dead_code)]
#[path = "../../../../bn/cl-chain/tests/support/node.rs"]
mod node;
mod report;
mod slice;
#[allow(dead_code)]
#[path = "../../../../bn/cl-chain/tests/support/mod.rs"]
mod support;

use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use consensus_types::Mainnet;
use driver::{Anchor, Plan};
use network_config::{ChainConfig, Genesis, Network};
use serde_json::{json, Value};
use ssz::Encode;
use std::path::Path;
use std::time::Duration;
use testkit::anchor::load_anchor;
use tree_hash::TreeHash;

/// The program of a [`host::Host`].
const CL_CHAIN: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-chain");

const USAGE: &str = "\
usage: storage-gate --anchor DIR --slice DIR --until SLOT --out DIR --node-id 0xID \
[--column-load-ms N]
       storage-gate check ANCHOR_DIR SLICE_DIR
See crates/tools/bn-e2e/README.md.";

fn hoodi() -> Result<(ChainConfig, Genesis), String> {
    let config = ChainConfig::load(Network::Hoodi).map_err(|e| e.to_string())?;
    Ok((config, Network::Hoodi.genesis().expect("a pinned genesis")))
}

/// Checks the segments that `slice` has now, without a replay. It gives the last block.
fn check(anchor: &str, slice: &str) -> Result<Value, String> {
    let anchor = load_anchor::<Mainnet>(Path::new(anchor)).map_err(|e| e.to_string())?;
    let root = anchor.into_parts().1.message.tree_hash_root();
    let last = slice::check::<Mainnet>(Path::new(slice), &hoodi()?, root)?;
    Ok(json!({ "last_block": last.slot, "has_envelope": last.envelope.is_some() }))
}

/// The plan of the arguments, which are pairs of a name and a value.
fn plan(args: &[String]) -> Result<Plan, String> {
    let get = |name: &str| {
        let pair = args.chunks(2).find(|pair| pair[0] == name);
        let value = pair.and_then(|pair| pair.get(1));
        value.ok_or_else(|| format!("{name} is required"))
    };
    for pair in args.chunks(2) {
        if !USAGE.contains(&format!("{} ", pair[0])) || pair.len() != 2 {
            return Err(format!("{:?} is not an argument with a value", pair[0]));
        }
    }
    let number = |text: &String| text.parse::<u64>().map_err(|e| format!("{text:?}: {e}"));
    let load = get("--column-load-ms").ok().map(number).transpose()?;
    let node_id = get("--node-id")?.parse();
    let out = Path::new(get("--out")?);
    std::fs::create_dir_all(out).map_err(|e| format!("--out: {e}"))?;

    let (config, genesis) = hoodi()?;
    let network = ChainNetwork::new("storage-gate", config.clone(), genesis);
    let link = chain_link::<Mainnet>(&network.map_err(|e| e.to_string())?, system_ms())?;
    let anchor = load_anchor::<Mainnet>(Path::new(get("--anchor")?)).map_err(|e| e.to_string())?;
    let (state, block) = anchor.into_parts();
    Ok(Plan {
        network: (config, genesis),
        link,
        // cl-chain has the network in it.
        files: Default::default(),
        edit: |text| {
            let line = text.lines().find(|line| line.starts_with("network_dir"));
            // The replay stops below the free floor. 5% of a large disk is more than it needs.
            text.replace(line.unwrap(), "network = \"hoodi\"").replace(
                "[chain.engine]\n",
                "[chain.disk_budget]\nfloor_percent = 3\n\n[chain.engine]\n",
            )
        },
        anchor: Anchor {
            slot: block.message.slot,
            root: block.message.tree_hash_root(),
            block: block.as_ssz_bytes(),
            state: state.as_ssz_bytes(),
            validators: state.validators.len() as u64,
        },
        slice: get("--slice")?.into(),
        until: number(get("--until")?)?,
        out: out.canonicalize().map_err(|e| format!("--out: {e}"))?,
        node_id: node_id.map_err(|e| format!("--node-id: {e}"))?,
        column_load: load.map(Duration::from_millis),
        after_block: |_, _| (),
    })
}

fn main() {
    // cargo bench adds `--bench`.
    let args = std::env::args().skip(1).filter(|arg| arg != "--bench");
    let args = args.collect::<Vec<_>>();
    let runtime = tokio::runtime::Runtime::new().expect("a runtime");
    let done = match &args[..] {
        [check, anchor, slice] if check == "check" => self::check(anchor, slice),
        args => plan(args)
            .map_err(|why| format!("{why}\n{USAGE}"))
            .and_then(|plan| runtime.block_on(driver::run::<Mainnet>(plan))),
    };
    let report = done.unwrap_or_else(|why| {
        eprintln!("storage-gate: {why}");
        std::process::exit(1)
    });
    println!("{report:#}");
}

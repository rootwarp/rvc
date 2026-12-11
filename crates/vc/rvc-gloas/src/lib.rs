//! Gloas progressive SSZ merkleization island.
//!
//! #1445 moved every consumer off this crate. #1446 deleted the first container
//! group. #1447 deletes the remaining source. `Cargo.toml` stays until #1448
//! deletes the crate, the `libssz*` pins, and `gloas_stack_purity`.
//!
//! ```compile_fail
//! let _: rvc_gloas::Root = [0u8; 32];
//! ```
//!
//! KAT constants live in `rvc-spec-vectors`. This name is not on the crate root.
//!
//! ```compile_fail
//! let _ = rvc_gloas::KAT_GLOAS_BLOCK_SIGNING_ROOT;
//! ```

use eth_types::Root;
use libssz_derive::HashTreeRoot;
use libssz_types::ProgressiveList;
use thiserror::Error;

/// Decode failure. No caller remains; the type keeps `thiserror` linked.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum GloasError {
    #[error("invalid SSZ: {reason}")]
    InvalidBody { reason: String },
}

/// Names `libssz_derive` and `libssz_types` outside `#[cfg(test)]`.
#[derive(HashTreeRoot)]
#[allow(dead_code)]
struct LibsszFamilyTouch {
    n: u64,
    items: ProgressiveList<u64>,
}

/// Names `eth_types::Root` so the production out-edge stays in the lib build.
const _: Root = [0u8; 32];

mod merkle;

#[cfg(test)]
mod dev_dependencies {
    use eth_types::Checkpoint;
    use proptest::prelude::*;
    use rvc_spec_vectors::gloas_spec_kat::minimal;
    use ssz::{Decode, Encode};
    use tree_hash::TreeHash;

    #[test]
    fn pinned_spec_tag_and_checkpoint_codecs_stay_linked() {
        assert!(minimal::SPEC_TAG.starts_with('v'));
        let value = Checkpoint { epoch: 1, root: [2u8; 32] };
        let encoded = value.as_ssz_bytes();
        let decoded = Checkpoint::from_ssz_bytes(&encoded).expect("Checkpoint SSZ round-trip");
        assert_eq!(decoded, value);
        assert_eq!(value.tree_hash_root().as_slice().len(), 32);
    }

    proptest! {
        #[test]
        fn proptest_checkpoint_epoch_roundtrip(epoch in any::<u64>()) {
            let value = Checkpoint { epoch, root: [0u8; 32] };
            let encoded = value.as_ssz_bytes();
            let decoded = Checkpoint::from_ssz_bytes(&encoded).expect("Checkpoint SSZ round-trip");
            prop_assert_eq!(decoded.epoch, epoch);
        }
    }
}

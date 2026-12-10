//! Test-only helpers for EIP-2335 keystore fixtures and the L5 sentinel schedule.
//!
//! Gated by `cfg(any(test, feature = "test-utils"))`. Enable the feature only
//! from `[dev-dependencies]`:
//!
//! ```toml
//! [dev-dependencies]
//! crypto = { workspace = true, features = ["test-utils"] }
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use eth_types::{ForkSchedule, Root};

use crate::{EncryptionKdf, Keystore, SecretKey, PUBLIC_KEY_BYTES_LEN};

/// Phase0 block signing root from `crates/vc/crypto/tests/signing_root_kat.rs` (issue 2.9).
pub const KAT_BLOCK_SIGNING_ROOT_PHASE0: Root = [
    0x80, 0x1f, 0xbd, 0x74, 0x17, 0x52, 0xf6, 0xa9, 0xab, 0xaf, 0x0f, 0xd8, 0x20, 0xf9, 0xb3, 0x1b,
    0xb7, 0x8f, 0xc4, 0xba, 0x26, 0x9b, 0x51, 0x3a, 0x38, 0xd6, 0xfd, 0xf3, 0xf7, 0x9d, 0xad, 0x8c,
];
/// Electra-boundary attestation signing root from `signing_root_kat.rs` (issue 2.9).
pub const KAT_ATTESTATION_SIGNING_ROOT_ELECTRA_BOUNDARY: Root = [
    0x28, 0x15, 0x19, 0xab, 0x10, 0xc9, 0x03, 0x76, 0x54, 0x79, 0xae, 0xd8, 0xa4, 0xec, 0x73, 0xae,
    0x7b, 0x3c, 0x9a, 0x2f, 0x90, 0xf8, 0xa2, 0x12, 0x53, 0x1b, 0x93, 0x8e, 0x7b, 0xe7, 0xcb, 0x5c,
];
/// Phase0 aggregate-and-proof signing root from `signing_root_kat.rs` (issue 2.9).
pub const KAT_AGGREGATE_AND_PROOF_SIGNING_ROOT_PHASE0: Root = [
    0xbb, 0x54, 0x16, 0xb3, 0xdc, 0xde, 0xb5, 0x86, 0xb5, 0x4c, 0xe6, 0xcc, 0xe8, 0x39, 0x33, 0xf9,
    0xa0, 0x60, 0x1d, 0xc4, 0xe3, 0x53, 0xc9, 0x85, 0x58, 0x83, 0x25, 0x6a, 0xd4, 0x4b, 0xf3, 0x84,
];
/// Electra aggregate-and-proof signing root of [`kat_electra_aggregate_and_proof`]
/// at fork version `0x05000000` and genesis validators root `0xaa…`.
///
/// Independent value from `eth-ssz-specs==0.1.0` (pyspec SSZ and
/// `compute_signing_root`); `signing_root_kat.rs` pins the same bytes.
pub const KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT: Root = [
    0x90, 0x5a, 0x0f, 0x50, 0x0c, 0x08, 0x7e, 0xdf, 0x43, 0x87, 0x77, 0xd1, 0x8d, 0xdc, 0x2b, 0xb7,
    0xc9, 0xfc, 0x57, 0x1a, 0xa1, 0x0a, 0xa6, 0xe4, 0xc0, 0x52, 0xe4, 0x6e, 0x0e, 0x0f, 0x5b, 0xe2,
];
/// The same object as [`KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT`] at the Fulu
/// fork version `0x06000000` (same source).
pub const KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT_FULU: Root = [
    0xa5, 0x78, 0x81, 0x6b, 0xc7, 0xc9, 0xaf, 0x90, 0xf8, 0xe4, 0x9c, 0x51, 0x1d, 0x87, 0x6a, 0x3e,
    0xbe, 0x81, 0xa1, 0x18, 0x24, 0xf6, 0xee, 0x97, 0xee, 0xd4, 0x9f, 0x06, 0x31, 0x6c, 0x5e, 0x68,
];

/// The Electra aggregate-and-proof of [`KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT`]
/// (slot 1600, the first slot of epoch 50).
#[must_use]
pub fn kat_electra_aggregate_and_proof() -> eth_types::ElectraAggregateAndProof {
    eth_types::ElectraAggregateAndProof {
        aggregator_index: 42,
        aggregate: eth_types::ElectraAttestation {
            aggregation_bits: vec![0xff; 4],
            data: eth_types::AttestationData {
                slot: 1600,
                index: 0,
                beacon_block_root: [1u8; 32],
                source: eth_types::Checkpoint { epoch: 49, root: [2u8; 32] },
                target: eth_types::Checkpoint { epoch: 50, root: [3u8; 32] },
            },
            signature: vec![0xaa; 96],
            committee_bits: vec![0x01, 0, 0, 0, 0, 0, 0, 0],
        },
        selection_proof: vec![0xbb; 96],
    }
}
/// Phase0 sync-committee message signing root from `signing_root_kat.rs`.
pub const KAT_SYNC_COMMITTEE_MESSAGE_SIGNING_ROOT_PHASE0: Root = [
    0x5c, 0xfb, 0x10, 0x98, 0xb7, 0x3a, 0x93, 0xeb, 0x68, 0xe3, 0x79, 0x03, 0xf6, 0x6a, 0xcd, 0x7a,
    0xf9, 0xec, 0x54, 0xe1, 0x09, 0x88, 0x8d, 0xf1, 0xab, 0x21, 0x84, 0x1a, 0x97, 0x0f, 0xb0, 0x74,
];
/// EIP-7044 Deneb-capped exit signing root from `signing_root_kat.rs` (issue 2.9).
pub const KAT_VOLUNTARY_EXIT_SIGNING_ROOT_EIP7044_DENEB: Root = [
    0xe7, 0x43, 0x2d, 0x27, 0xaf, 0x0c, 0x7e, 0xe4, 0xe3, 0x98, 0xb6, 0xa9, 0xd6, 0x02, 0xd0, 0x2f,
    0x46, 0xf1, 0xea, 0x97, 0x29, 0xe4, 0x3a, 0xce, 0x3a, 0xa2, 0x78, 0xf9, 0x3e, 0x03, 0xd4, 0xe1,
];
/// Phase0 selection-proof signing root (slot 100) from `signing_root_kat.rs`.
pub const KAT_SELECTION_PROOF_SIGNING_ROOT_PHASE0: Root = [
    0x49, 0x98, 0x34, 0x4d, 0xc2, 0x6f, 0x87, 0x23, 0xf3, 0x8c, 0x80, 0x43, 0xd9, 0x6b, 0x76, 0xa8,
    0x92, 0x14, 0xee, 0xd0, 0x54, 0x0e, 0x3c, 0x28, 0x3c, 0x8a, 0xd0, 0x4c, 0x8f, 0x4d, 0xb7, 0xaf,
];
/// Altair selection-proof signing root (slot 74240 * 32) from `signing_root_kat.rs`.
pub const KAT_SELECTION_PROOF_SIGNING_ROOT_ALTAIR: Root = [
    0x5f, 0xcb, 0x4a, 0xf2, 0x8d, 0x98, 0x73, 0xca, 0x50, 0xd8, 0x04, 0xa0, 0xcf, 0xbb, 0x9f, 0xdb,
    0x69, 0x17, 0xe4, 0xa9, 0xad, 0x9f, 0x14, 0x8c, 0xd8, 0x6c, 0x58, 0x91, 0xeb, 0xf1, 0x49, 0xac,
];
/// Builder-registration signing root from `signing_root_kat.rs` (Altair + zero GVR).
pub const KAT_BUILDER_REGISTRATION_SIGNING_ROOT: Root = [
    0x06, 0x13, 0x1b, 0x3a, 0x74, 0x1b, 0xd5, 0x52, 0x58, 0x93, 0xbf, 0xe1, 0x4d, 0x62, 0xb9, 0xb4,
    0xfc, 0x10, 0x8b, 0x1f, 0x01, 0xc4, 0xc9, 0x51, 0x97, 0xeb, 0x7f, 0xc5, 0x6e, 0xeb, 0x44, 0x89,
];

/// Compressed fork schedule with Gloas at the far-future sentinel (`u64::MAX`).
///
/// Pre-Gloas forks activate at epochs 10/20/30/40/50/60. ADR-009 / L5 (issue
/// 6.13): existing signing roots stay byte-identical while Gloas is unscheduled.
#[must_use]
pub fn sentinel_gloas_schedule() -> ForkSchedule {
    ForkSchedule {
        genesis_fork_version: [0x00, 0x00, 0x00, 0x00],
        altair_fork_epoch: 10,
        altair_fork_version: [0x01, 0x00, 0x00, 0x00],
        bellatrix_fork_epoch: 20,
        bellatrix_fork_version: [0x02, 0x00, 0x00, 0x00],
        capella_fork_epoch: 30,
        capella_fork_version: [0x03, 0x00, 0x00, 0x00],
        deneb_fork_epoch: 40,
        deneb_fork_version: [0x04, 0x00, 0x00, 0x00],
        electra_fork_epoch: 50,
        electra_fork_version: [0x05, 0x00, 0x00, 0x00],
        fulu_fork_epoch: 60,
        fulu_fork_version: [0x06, 0x00, 0x00, 0x00],
        gloas_fork_epoch: u64::MAX,
        gloas_fork_version: [0x07, 0x00, 0x00, 0x00],
    }
}

/// On-disk test keystore produced by [`create_test_keystore`].
#[derive(Debug)]
pub struct TestKeystore {
    /// Absolute path of the written JSON file.
    pub path: PathBuf,
    /// Secret key that was encrypted into the file.
    pub secret_key: SecretKey,
    /// Encrypted keystore value (also serialized to [`Self::path`]).
    pub keystore: Keystore,
}

impl TestKeystore {
    /// Compressed BLS public key bytes for the fixture secret key.
    #[must_use]
    pub fn pubkey(&self) -> [u8; PUBLIC_KEY_BYTES_LEN] {
        self.secret_key.public_key().to_bytes()
    }
}

/// Create a cheap EIP-2335 keystore under `dir` for tests.
///
/// Covers the former local helpers (pubkey-only, `(path, sk)`, `(pubkey, sk)`):
/// - Generates a random secret key when `secret_key` is `None`.
/// - Writes `{hex(pubkey)}.json` using [`EncryptionKdf::scrypt_cheap_for_tests`].
/// - Returns path, secret key, and keystore so callers can take what they need.
///
/// # Panics
///
/// Panics on encryption or I/O failure (test helper).
pub fn create_test_keystore(
    dir: &Path,
    password: &str,
    secret_key: Option<SecretKey>,
) -> TestKeystore {
    let secret_key = secret_key.unwrap_or_else(SecretKey::generate);
    let pubkey = secret_key.public_key().to_bytes();
    let keystore = Keystore::encrypt(
        &secret_key,
        password.as_bytes(),
        "",
        EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("test keystore encrypt");
    let path = dir.join(format!("{}.json", hex::encode(pubkey)));
    std::fs::write(&path, keystore.to_json().expect("serialize test keystore"))
        .expect("write test keystore");
    TestKeystore { path, secret_key, keystore }
}

/// A `#[global_allocator]` for a test binary that counts each heap block that
/// still holds a canary when it is freed or reallocated.
///
/// A [`zeroize::Zeroizing`] buffer is cleared before it is freed, so a read
/// that keeps a secret only in such buffers frees no block that holds the
/// secret. Install it in a test binary with one test, because the counters
/// are process-global:
///
/// ```ignore
/// #[global_allocator]
/// static GLOBAL: crypto::test_utils::CanaryScan = crypto::test_utils::CanaryScan;
/// ```
///
/// Each block is zeroed when it is allocated, and the grown part of a block is
/// zeroed when it is reallocated. Thus each byte that the scan reads is
/// initialized, and a block that the allocator gives again cannot hold a
/// canary from an earlier use.
pub struct CanaryScan;

/// The armed canary. `ARMED_LOCK` guards both fields, so that a reader always
/// gets the pointer and the length of the same canary.
struct ArmedCanary {
    ptr: *const u8,
    len: usize,
}

static ARMED_LOCK: AtomicBool = AtomicBool::new(false);
static ARMED: SpinCell = SpinCell(UnsafeCell::new(ArmedCanary { ptr: std::ptr::null(), len: 0 }));
static CANARY_COPIES: AtomicUsize = AtomicUsize::new(0);

struct SpinCell(UnsafeCell<ArmedCanary>);

// SAFETY: the cell is read and written only while `ARMED_LOCK` is held
// (`with_armed`), and `ArmedCanary` points only to a `&'static [u8]`.
#[allow(unsafe_code)]
unsafe impl Sync for SpinCell {}

/// Runs `f` on the armed canary under `ARMED_LOCK`. A spin lock, because a
/// lock that allocates cannot be used in an allocator. `f` must not allocate.
#[allow(unsafe_code)]
fn with_armed<T>(f: impl FnOnce(&mut ArmedCanary) -> T) -> T {
    while ARMED_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
    // SAFETY: `ARMED_LOCK` is held, so no other reference to the cell exists.
    let result = f(unsafe { &mut *ARMED.0.get() });
    ARMED_LOCK.store(false, Ordering::Release);
    result
}

/// The armed canary, or `None` when the scan is not armed.
#[allow(unsafe_code)]
fn armed_canary() -> Option<&'static [u8]> {
    let (ptr, len) = with_armed(|armed| (armed.ptr, armed.len));
    // SAFETY: `arm` stores the pointer and the length of one `&'static [u8]`
    // under the lock, and the lock gives both back together.
    (len > 0).then(|| unsafe { std::slice::from_raw_parts(ptr, len) })
}

impl CanaryScan {
    /// # Safety
    ///
    /// `ptr` must point to a live heap block of `len` bytes that this
    /// allocator made, so each of its bytes is initialized.
    #[allow(unsafe_code)]
    unsafe fn count_if_holds_canary(ptr: *const u8, len: usize) {
        let Some(canary) = armed_canary() else {
            return;
        };
        if len < canary.len() {
            return;
        }
        // SAFETY: the caller gives a live block of `len` initialized bytes.
        let block = unsafe { std::slice::from_raw_parts(ptr, len) };
        if block.windows(canary.len()).any(|window| window == canary) {
            CANARY_COPIES.fetch_add(1, Ordering::SeqCst);
        }
    }
}

// SAFETY: each method forwards to `System` with the same arguments. `alloc`
// returns zeroed memory and `realloc` zeroes the grown part, so each byte of
// a live block is initialized. The scan only reads a block before `System`
// frees or moves it.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CanaryScan {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            Self::count_if_holds_canary(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe {
            Self::count_if_holds_canary(ptr, layout.size());
            let new_ptr = System.realloc(ptr, layout, new_size);
            if !new_ptr.is_null() && new_size > layout.size() {
                new_ptr.add(layout.size()).write_bytes(0, new_size - layout.size());
            }
            new_ptr
        }
    }
}

/// Disarms the scan when it drops, also when the scanned code panics.
struct Disarm;

impl Drop for Disarm {
    fn drop(&mut self) {
        with_armed(|armed| *armed = ArmedCanary { ptr: std::ptr::null(), len: 0 });
    }
}

/// Runs `run` with the [`CanaryScan`] armed for `canary`, and returns the
/// number of heap blocks that held `canary` when they were freed or
/// reallocated. The scan is disarmed when `run` returns or panics. The count
/// is zero if the binary does not install [`CanaryScan`].
pub fn canary_copies_freed_by(canary: &'static [u8], run: impl FnOnce()) -> usize {
    assert!(!canary.is_empty(), "the canary must not be empty");
    CANARY_COPIES.store(0, Ordering::SeqCst);
    // The assert runs after the lock is released: a panic under the lock
    // would stop each later allocation.
    let was_armed = with_armed(|armed| {
        let was_armed = armed.len != 0;
        if !was_armed {
            *armed = ArmedCanary { ptr: canary.as_ptr(), len: canary.len() };
        }
        was_armed
    });
    assert!(!was_armed, "a canary scan is already armed");
    let disarm = Disarm;
    run();
    drop(disarm);
    CANARY_COPIES.load(Ordering::SeqCst)
}

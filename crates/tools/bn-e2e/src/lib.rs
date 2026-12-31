//! End-to-end tests of the beacon node services (`tests/`). Cargo needs this library for the
//! dev-dependency of the crate on itself, which turns on `test-config`. It has only the heap counter of
//! the test binary.

pub mod heap;

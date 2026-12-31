//! `cl-p2p-test` for the tests of this crate (feature `test-config`): cargo builds the programs of a
//! crate only for its own tests. It reads its config from `$CL_P2P_TEST_CONFIG`. Never deploy it.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_p2p::service::main(cl_p2p::service::Build::Test))
}

//! `cl-discv5-test` for the tests of this crate (feature `test-config`): cargo builds the programs of a
//! crate only for its own tests. It reads its config from `$CL_DISCV5_TEST_CONFIG`. Never deploy it.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_discv5::process::main(cl_discv5::process::Build::Test))
}

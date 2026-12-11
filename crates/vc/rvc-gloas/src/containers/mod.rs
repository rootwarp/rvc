//! Island container declarations.

pub(crate) mod leaves;
pub(crate) mod payload;

// #1447 deletes `requests.rs`. Its field types lived in the container group #1446 removed.
#[cfg(any())]
pub(crate) mod requests;

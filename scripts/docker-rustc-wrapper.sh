#!/bin/sh
# RUSTC_WRAPPER for the image build. Cargo runs `<this file> rustc <arguments>`.
#
# The musl host of the chef image links each build script as a static binary by
# default. The build script of mdbx-sys loads libclang with dlopen, and a static
# musl binary has no dlopen. Cargo gives CARGO_TARGET_<TRIPLE>_RUSTFLAGS only to
# the crates that it compiles with --target. Thus this wrapper links the host
# code (build scripts) dynamically. It does not change a compile with --target,
# and the binaries of the images do not contain host code.
set -eu

for arg in "$@"; do
  case "$arg" in
    --target | --target=*) exec "$@" ;;
  esac
done
exec "$@" -C target-feature=-crt-static

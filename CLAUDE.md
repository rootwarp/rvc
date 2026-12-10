# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

rs-vc is a Rust-based Validator Client.

## Monorepo

This repository holds the validator client and the beacon node.
The decision record is `docs/decisions/eth-swarm-monorepo.md`.

- Shared crates live in `crates/common/`.
- Beacon-node crates live in `crates/bn/`.
- Validator-client crates live in `crates/vc/`.
- Tool crates live in `crates/tools/`.
- `bin/` stays.
- The layer rule applies to normal dependencies and to dev-dependencies.
- A crate in `crates/common/` depends only on crates in `crates/common/`.
- A crate in `crates/bn/` does not depend on a crate in `crates/vc/`.
- A crate in `crates/vc/` does not depend on a crate in `crates/bn/`.
- A crate in `crates/tools/` or in `bin/` may depend on any group.
- AGENTS.md states the migration exception for the line cap. Stop at 1,800 adapted lines. The Red check applies to new tests only.
- The phase plan and the per-crate recipe are in `plan/eth-swarm-migration/README.md`.

The commands and the rules in the eth-swarm `CLAUDE.md` move into a beacon-node section of this file and of AGENTS.md.
Move one part with each crate that needs that part.

## Commands

```bash
# Build
cargo build
cargo build --release

# Check and lint
cargo check
cargo fmt
make clippy        # The CI clippy commands: AGENTS.md "Before opening the PR"

# Test (the pre-PR gate in AGENTS.md is nextest: one process per test)
cargo nextest run --workspace --all-features
cargo nextest run -p <crate> test_name     # Run single test
cargo nextest run --no-capture             # Run with output
# Plain `cargo test` is best-effort: one process per test binary, so
# process-global metrics can race.
```

## Git Workflow

- `main` branch: primary branch
- `develop` branch: development branch
- Agent workflow rules (branching, one commit per issue, PR into develop, no self-review): see AGENTS.md

## Code Conventions

### Naming
- `snake_case` for functions, methods, variables, modules, and crates
- `PascalCase` for types, traits, and enum variants
- `SCREAMING_SNAKE_CASE` for constants and statics
- Prefix unused variables with `_`

### Error Handling
- Use `Result<T, E>` for recoverable errors
- Use `?` operator for error propagation
- Define custom error types with `thiserror` for libraries or `anyhow` for applications
- Avoid `.unwrap()` in production code; prefer `.expect("reason")` when panicking is intentional

### Style
- Run `cargo fmt` before committing
- Run `make clippy` (the CI clippy commands that AGENTS.md lists) and address warnings
- Prefer `impl Trait` over `dyn Trait` when possible
- Use `Self` to refer to the implementing type in impl blocks
- Prefer iterators and combinators over manual loops when clearer

### Documentation
- Use `///` for public API documentation
- Use `//!` for module-level documentation
- Minimize comments if there is no epecific reasons. Code is the document itself
- Include examples in doc comments for public functions

## Testing

### Organization
- Place unit tests in a `#[cfg(test)]` module at the bottom of each file
- Place integration tests in `tests/` directory
- Use descriptive test names: `test_function_does_expected_behavior`

### KAT-first policy (signing / container roots)

Every test that covers a **signing root** or **container `hash_tree_root`** must assert against a
**known-answer vector** sourced from a reference client, `remerkleable`, or the official
consensus-spec tests (`EXTERNAL_*` / `KAT_*` / `SPEC_*` constants). Self-consistency-only
assertions (`compute_x(a) == a.tree_hash_root()`) are never the sole coverage for a spec-defined
value — that pattern shipped green tests for wrong tree-hash / field-order bugs (F122).

CI enforces a name-pattern scan (`.*(tree_hash|signing_root|_root)$`) in
`crates/tools/architecture-tests/tests/kat_policy.rs`. New matches need a KAT constant in the body, a
documented `// kat_exempt: <reason>` marker, or (exceptional) a **removal** from the shrinking-only
`EXEMPTIONS` list — never a silent addition.

**Review checklist:** for any PR that adds or renames a `*_root` / `*tree_hash*` / `*signing_root*`
test, confirm it is KAT-anchored or explicitly `kat_exempt` with a reason.

### TDD Cycle (Kent Beck)

Follow the RED → GREEN → REFACTOR cycle:

1. **RED**: Write a failing test first
   - Define the expected behavior before writing implementation
   - Run the test and confirm it fails for the right reason

2. **GREEN**: Write the minimum code to make the test pass
   - Focus only on making the test pass
   - Don't worry about elegance or optimization yet

3. **REFACTOR**: Improve the code while keeping tests green
   - Remove duplication
   - Improve naming and structure
   - Ensure all tests still pass after changes

Repeat this cycle for each new piece of functionality.

# eth-swarm migration

This file is the phase plan and the per-crate recipe.
The decision record is `docs/decisions/eth-swarm-monorepo.md`.
The source commit is `a0b8f25` (`a0b8f2571410cac670fd2057ac356a7f05b3a688`) on `rootwarp/eth-swarm`.
Fetch that commit as `refs/esm/eth-swarm` when the ref is absent.
ESM-0.3 (#1353) does that fetch in CI.

This issue does not move code.
Later issues use the recipe below.

## Phases

| Issue | Phase | Scope |
| --- | --- | --- |
| #1343 | Phase 0, Foundations | Decision record, freeze (#1352, closed, no pull request here), copy script, provenance script, layout move, dependency convergence, deny bans, and the CI split. No eth-swarm crate arrives in this phase. Only `check-ssz-revs.sh` and `check-dep-cycles.sh` move. |
| #1344 | Phase 1, Foundation crates | Shared crates go into `crates/common/`: network-config, crypto-bls, consensus-types. Beacon-node crates go into `crates/bn/`: crypto-kzg, engine-api, ethswarm-proto, with `proto/`. |
| #1345 | Phase 2, Beacon-node libraries | Libraries go into `crates/bn/`: p2p-wire, store-schema, state-transition, cl-chain-columns, cl-verify-cache, ipc, fork-choice, gossip-validation. Test tooling goes into `crates/tools/`: testkit with `testing/replay`, and spec-tests with the spec-vector files under `testing/`. |
| #1346 | Phase 3, De-duplicate shared code | One crate per shared domain. ESM-3.1 to ESM-3.5 can run in parallel with Phase 4 and Phase 5. ESM-3.1, ESM-3.4, and ESM-3.5 are above the line cap, so each is a sequence of smaller issues. ESM-3.6 waits until Phases 4, 5, and 6, and ESM-3.1 to ESM-3.5, are merged. |
| #1347 | Phase 4, Service platform | node-key, ci-checks, cl-engine, svc-runtime. |
| #1348 | Phase 5, Services | cl-verify, cl-sync, cl-discv5, cl-chain, cl-store, cl-api, and cl-p2p. The libp2p pin (#1392) is already closed. |
| #1349 | Phase 6, Launcher, tooling, and ops | cl-node, devnet-probe, fuzz, bench, ops with `testing/kurtosis`, workflows, and Docker images. #1394 transfers the remaining eth-swarm issues. That transfer is lead-only and has no pull request here. |
| #1350 | Phase 7, Integration | One Beacon API JSON crate, end-to-end tests of this client against the in-repo beacon node, one launcher, one metrics library (ESM-7.4, #1405), and the read-only archive of eth-swarm (#1406, lead-only, no pull request here). |

## Issue index

Phase 0 (#1343): #1351, #1352, #1353, #1354, #1355, #1356, #1357, #1358, #1359.

Phase 1 (#1344): #1360 network-config, #1361 crypto-bls, #1362 crypto-kzg, #1363 consensus-types, #1364 engine-api, #1365 ethswarm-proto.

Phase 2 (#1345): #1366 p2p-wire, #1367 store-schema, #1368 state-transition, #1369 cl-chain-columns, #1370 cl-verify-cache, #1371 ipc, #1372 testkit, #1373 fork-choice, #1374 gossip-validation, #1375 spec-tests.

Phase 3 (#1346): #1376 eth-types, #1377 networks and forks, #1378 crypto, #1379 spec vectors, #1380 rvc-gloas, #1381 deny duplicates.

Phase 4 (#1347): #1382 node-key, #1383 ci-checks, #1384 cl-engine, #1385 svc-runtime.

Phase 5 (#1348): #1386 cl-verify, #1387 cl-sync, #1388 cl-discv5, #1389 cl-chain, #1390 cl-store, #1391 cl-api, #1393 cl-p2p.

Phase 6 (#1349): #1395 cl-node, #1396 devnet-probe, #1397 fuzz, #1398 bench, #1399 ops and kurtosis, #1400 workflows, #1401 Docker, #1394 issue transfer.

Phase 7 (#1350): #1402 beacon-api-types, #1403 end-to-end, #1404 launcher, #1405 metrics, #1406 archive.

## Per-crate recipe

Do these steps for each crate.
Copy the tree first.
Then adapt only what this repository requires.

1. Run `scripts/esm/migrate-crate.sh` with the crate name and the group (`common`, `bn`, `vc`, or `tools`). The script copies the crate from `a0b8f25`. The commit trailer is `Migrated-From: rootwarp/eth-swarm@a0b8f25` plus the source path.
2. Run `scripts/esm/check-provenance.sh`. The script prints verbatim files, adapted files, new files, and the adapted line count. The script exits non-zero above 1,800 adapted lines. Put that summary in the pull-request body. Review the adaptations.
3. Add the crate to workspace `members`. Each dependency uses `workspace = true`.
4. Register the crate with the architecture tests. Add a row to `CLASSIFICATION` in `crates/tools/architecture-tests/src/lib.rs`. Update `EXPECTED_MEMBER_COUNT` in `crates/tools/architecture-tests/tests/orphan_dirs.rs`. Run `make architecture-doc`.
5. Adapt lints, the KAT policy, the layer rule, and paths. A production `unsafe` file in a beacon-node crate follows the decision record. The file sets `#![allow(unsafe_code)]`. Each block has a `// SAFETY:` comment. The file is on the reviewed allow-list. Do not add an entry to `EXEMPTIONS` in `crates/tools/architecture-tests/tests/kat_policy.rs`. A new root test has a KAT constant or a `kat_exempt` reason.
6. Port a guard script that names this crate last. Port its tests and its CI step in the same pull request.
7. Every required CI gate is green before the pull request opens:
   - `cargo fmt --all -- --check`
   - `make clippy` (the four commands in AGENTS.md)
   - `cargo doc --locked --workspace --no-deps --lib` for the default features, and again with `--all-features`. Set `RUSTDOCFLAGS` to `-D warnings`.
   - `cargo machete`
   - `cargo audit`
   - `cargo deny check advisories bans sources`
   - the strict gitleaks scan from AGENTS.md
   - `pytest scripts/tests`
   - `cargo nextest run --workspace --all-features`
8. After the merge, the lead transfers the open eth-swarm issues for that crate with `gh issue transfer`. The transfer is not a pull request in this repository.

## Line cap

A commit with a `Migrated-From:` trailer uses the migration exception in AGENTS.md.
Count only adapted lines.
Stop at 1,800 adapted lines.
The Red check applies to new tests only.
A copied test does not need a Red check.

## Notes for later issues

- #1354 moves the current crates into `crates/vc/` and `crates/tools/` before the first eth-swarm crate arrives. `bin/` does not move. `crates/common/` and `crates/bn/` appear with the first crate that needs them.
- The layer rule in the decision record applies to dev-dependencies and to normal dependencies. #1354 adds the layer-rule test. Each later crate keeps the rule.
- ESM-3.6 (#1381) denies duplicate crate versions. It waits for every workspace crate.
- #1394 and #1406 are lead-only. They have no pull request in this repository.

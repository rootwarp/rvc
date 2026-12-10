# TRC-6a — executor spawn census

Production executor sites. Shape A = 0. Shape B = 6. Detached = 12. Total = 18.

`register_opt(..., None)` is not a site. A `// detached:` comment sits on the line immediately above each detached call. The six shape B calls have no such comment.

Rows are content anchors. A line number is not a key. `census_anchors_match_sources` checks them.

## How a row is keyed

Production sites are `(file, enclosing item, task, call)`. Shape B loops are `(loop file, item containing the loop)`. Not-sites are `(file, enclosing item, task)`. The task is the whole first argument: a plain string literal, or a `const` item in the production prefix, outside every `()` `[]` `{}`, with no `#[cfg]` or `#[cfg_attr]`, whose initializer is a plain string followed by `;`. A const generic parameter is not a declaration. A twin `const` at any depth, or any other ident of that name in the prefix (`let`, `static`, `use`, a parameter, a pattern), fails the call; the lookup is lexical, not a scope resolver. The next token is a comma. The scan reads lexer tokens. `enclosing_item` resolves the item on the production prefix, the source above the first `#[cfg(test)]` followed by `mod`. A `mod`, `impl`, `trait`, or `macro_rules!` inside a function keeps that function as a prefix (`first::L::run`). A hit inside an item whose name is declared twice, an untrusted token stream, or a hit outside every fn and `macro_rules!` fails the file. A path cell is repo-relative. Each table has one heading, the expected header, and one separator; an indented row, a code fence, or a second table fails the check.

## Production sites (18)

| File | Item | Task | Call | Bucket | Reason |
|---|---|---|---|---|---|
| `bin/rvc/src/logging.rs` | `spawn_log_reload_handler` | `log_reload` | spawn | detached | SIGHUP log-reload handler; process-lifetime signal loop, no caller trace to inherit. |
| `crates/vc/rvc/src/bootstrap/run.rs` | `run_with_clock` | `epoch.boundary.runner` | spawn | B | Iteration loop in `EpochBoundaryTask::run`. Each pass is a root `epoch.boundary` span that follows from the loop span. |
| `crates/vc/rvc/src/bootstrap/run.rs` | `run_with_clock` | `duty_orchestrator` | spawn | detached | Already a per-slot root inside the task (`DutyOrchestrator::run`, span `slot.process`); not shape B. The call is `executor.spawn_result`; this column is the pin kind `spawn`. |
| `crates/vc/rvc/src/bootstrap/run.rs` | `spawn_secret_provider_refresh` | `secret_provider_refresh` | spawn | detached | `RefreshService::run` in `crates/vc/secret-provider`; loop body is out of scope. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_background_tasks` | `metrics_server` | spawn | detached | Metrics server; serve loop is `serve_metrics_on` in `crates/vc/metrics`, out of P1-1 scope. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_background_tasks` | `monitoring_push` | spawn | B | Iteration loop in `start_monitoring_push`. TRC-6b owns the per-iteration root. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_background_tasks` | `proposer_config_refresh` | spawn | B | Iteration loop in `start_proposer_config_refresh_with`. TRC-6b owns the per-iteration root. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_sse_subscriber` | `bn.sse` | register | detached | BN SSE subscriber; process-lifetime Infra handle, loop lives in bn-manager, out of P1-1 scope. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_sse_subscriber` | `bn.sse.cancel` | spawn | detached | Cancel-forwarder for `bn.sse`; not an iteration loop. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_sync_monitor` | `bn.sync_monitor` | register | detached | BN sync monitor; process-lifetime Infra handle, loop lives in bn-manager, out of P1-1 scope. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_sync_monitor` | `bn.sync_monitor.cancel` | spawn | detached | Cancel-forwarder for `bn.sync_monitor`; not an iteration loop. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_proposer_sync_monitor` | `bn.proposer_sync_monitor` | register | detached | Proposer BN sync monitor; process-lifetime Infra handle, loop lives in bn-manager, out of P1-1 scope. |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_proposer_sync_monitor` | `bn.proposer_sync_monitor.cancel` | spawn | detached | Cancel-forwarder for `bn.proposer_sync_monitor`; not an iteration loop. |
| `crates/vc/rvc/src/index_resolver.rs` | `spawn_index_resolver` | `index.resolve` | spawn | B | Iteration loop in `IndexResolver::run`. TRC-6b owns the per-iteration root. |
| `crates/vc/rvc/src/keymanager_adapters/spawn.rs` | `spawn_keymanager_api` | `keymanager_api` | spawn | detached | Keymanager API server; serve loop is `KeymanagerServer::serve_on` in `crates/vc/keymanager-api`, out of scope. |
| `crates/vc/rvc/src/liveness_loop.rs` | `spawn_liveness_loop` | `liveness_loop` | spawn | B | Iteration loop in `LivenessObservationLoop::run`. TRC-6b owns the per-iteration root. |
| `crates/vc/rvc/src/slashing_monitor.rs` | `spawn_with_interval` | `slashing_monitor` | spawn | B | Iteration loop in `spawn_with_interval`. TRC-6b owns the per-iteration root. |
| `crates/vc/rvc/src/web3signer_keys.rs` | `spawn_web3signer_key_refresh` | `web3signer_key_refresh` | spawn | detached | `Web3SignerKeyRefresh::run`: one Web3Signer key list per interval; each refresh logs its own result. |

Shape A = 0. None of the 18 inherit a caller trace as a shape A root.

## Shape B loop sites

| Task | Spawn file | Spawn item | Loop file | Loop item |
|---|---|---|---|---|
| `monitoring_push` | `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_background_tasks` | `crates/vc/rvc/src/background_tasks/monitoring.rs` | `start_monitoring_push` |
| `proposer_config_refresh` | `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_background_tasks` | `crates/vc/rvc/src/background_tasks/config_url.rs` | `start_proposer_config_refresh_with` |
| `liveness_loop` | `crates/vc/rvc/src/liveness_loop.rs` | `spawn_liveness_loop` | `crates/vc/rvc/src/liveness_loop.rs` | `LivenessObservationLoop::run` |
| `slashing_monitor` | `crates/vc/rvc/src/slashing_monitor.rs` | `spawn_with_interval` | `crates/vc/rvc/src/slashing_monitor.rs` | `spawn_with_interval` |
| `index.resolve` | `crates/vc/rvc/src/index_resolver.rs` | `spawn_index_resolver` | `crates/vc/rvc/src/index_resolver.rs` | `IndexResolver::run` |
| `epoch.boundary.runner` | `crates/vc/rvc/src/bootstrap/run.rs` | `run_with_clock` | `crates/vc/rvc/src/orchestrator/epoch_boundary.rs` | `EpochBoundaryTask::run` |

## Not sites — `register_opt(..., None)`

These calls pass `None` and are not production sites. No `// detached:` comment.

| File | Item | Task | Call |
|---|---|---|---|
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_sse_subscriber` | `bn.sse` | register_opt |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_sync_monitor` | `bn.sync_monitor` | register_opt |
| `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_proposer_sync_monitor` | `bn.proposer_sync_monitor` | register_opt |
| `crates/vc/rvc/src/slashing_monitor.rs` | `spawn_with_interval` | `slashing_monitor` | register_opt |

The slashing-monitor `None` call is the old no-op detached site. It left the census.

## `liveness_loop.rs` `#[cfg(test)]` shape

The first bare `#[cfg(test)]` in `crates/vc/rvc/src/liveness_loop.rs` sits on a function and is indented. A later bare `#[cfg(test)]` does not sit on a function. The column-0 `#[cfg(test)]` is followed by `mod`. The production spawn is task `liveness_loop` in `spawn_liveness_loop`, after that first attribute and above the module attribute.

Truncating the file at the first bare `#[cfg(test)]` hides that spawn. The gate ends the production region at the first token `#[cfg(test)]` followed by `mod`, not at the first bare attribute.

`crates/tools/architecture-tests/tests/spawn_span_continuity.rs` pins this census at 18 under tracing ADR-009. The gate treats `///` and `//!` as comments, and does not count `register_opt(..., None)`. A site passes only when the preceding non-empty line is a `// detached:` comment, or it is one of the six shape-B rows and the loop file contains `follows_from` and one `parent: None,` whose next argument is that task. The item that holds the root is the census loop item. The first `loop {` after the root inside the root's block must be provably in place, or the row fails: the loop opens a statement, is a match arm value, or is a statement `let NAME =` value, and every opener between it and the root's block is a `{` in one exact shape (a bare or labeled block, `else {` after an accepted `if`, `loop {`, or an `if`/`while`/`for`/`match` head of plain tokens with no closure, `async`, `move`, `const`, `unsafe`, or macro). A `(` or `[` group or any other block on that path fails the row. The allow-list is empty.

## A-12 pin

```text
git diff 22aa3de5bf5ed0c03ed571694dc3a5652e460613 -- crates/vc/slashing/src/stage.rs
```

Empty on this commit. `crates/vc/slashing/src/stage.rs` is not edited. Blob sha `205106ae71c9c66d5ae4ad423fc7dd31412f690d` matches the pin.

## bn-manager raw `tokio::spawn` (not executor sites)

These calls are outside the executor scan (`crates/vc/rvc` + `bin/rvc`) and outside `raw_spawn` `ALLOW_LIST` (that list stays empty). #646 shifted them. They are not rows in the production-sites table above.

| File | Item | Call |
|---|---|---|
| `crates/vc/bn-manager/src/fan_out.rs` | `wait_for_complete_detached` | `tokio::spawn` |
| `crates/vc/bn-manager/src/fan_out.rs` | `spawn_detached` | `tokio::spawn` |
| `crates/vc/bn-manager/src/fan_out.rs` | `health_sender` | `tokio::spawn` |
| `crates/vc/bn-manager/src/manager.rs` | `BnManager::start_sse` | `tokio::spawn` |
| `crates/vc/bn-manager/src/manager.rs` | `AdmissionWatch::arm_local_fork_revoke_at` | `tokio::spawn` |
| `crates/vc/bn-manager/src/sse.rs` | `subscribe_events_admitted_inner` | `tokio::spawn` |
| `crates/vc/bn-manager/src/sync_status.rs` | `start_sync_monitor_publishing` | `tokio::spawn` |

`AdmissionWatch::arm_local_fork_revoke_at` starts one task for each local-only fork, at the first re-check in the last day before the fork (#1099). The task waits until the first slot of that fork (no wait when it already started), or until shutdown, revokes each node whose last evidence did not show the fork, runs one re-check, and ends.

`spawn_detached` and `wait_for_complete_detached` stay raw `tokio::spawn` calls. They are not executor tasks. Each one is counted, and `BnManager::wait_for_broadcast_drains` joins them after the Orchestrator tier for up to `block_publication`. A zero budget waits until the drains finish. A positive budget does not cancel a send that is still running. `health_sender` is not counted. Process shutdown can still drop the recorder, so a sample that is only queued is not kept. The drain does not use the caller's slot deadline. It ends at the attempt budget.

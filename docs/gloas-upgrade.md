# Gloas operator upgrade

What to set before pointing rvc at a Gloas-scheduled network, how to roll back,
and what is still unknown.

Linked from [running-guide.md](running-guide.md) (Configuration File). Dispatch
sites and the add-a-fork checklist live in [forks.md](forks.md). The class
inventory is [gloas-fork-hazard-audit.md](gloas-fork-hazard-audit.md).

The only fork dates here are the Gloas forks of Hoodi and Sepolia
([Hoodi and Sepolia](#hoodi-and-sepolia)). For each other network, read
`GLOAS_FORK_EPOCH` and every `*_DUE_BPS*` from the network's own config at run
time.

---

## Required config

### `[fork_schedule]` — local Gloas epoch and version

TOML only (`crates/vc/rvc-config/src/sections/fork_schedule.rs`). Unknown keys
under the table fail startup and name the key.

| Key | Role |
|-----|------|
| `gloas_fork_epoch` | Local Gloas activation epoch. Unset and `u64::MAX` (also the decimal string `18446744073709551615`) are unscheduled. |
| `gloas_fork_version` | Local 4-byte version as hex text (`0x` / `0X`). Compared as bytes at startup, not as a string. |

The BN half is `/eth/v1/config/spec` keys `GLOAS_FORK_EPOCH` /
`GLOAS_FORK_VERSION`, parsed by `parse_fork_schedule`
(`crates/vc/beacon/src/types.rs`). A missing BN key uses the unscheduled sentinels
`u64::MAX` / `[0xFF; 4]`. A scheduled `GLOAS_FORK_EPOCH` with no
`GLOAS_FORK_VERSION` is a parse error. A present but malformed value is a parse
error that names that key.

On `network = "hoodi"` and `network = "sepolia"`, the preset holds the Gloas
pair of the network, and an empty table uses it
(`Config::effective_fork_schedule`, `crates/vc/rvc/src/config/types.rs`). A key
that you set must have the preset value, or startup fails with
`[fork_schedule] ... does not match <network> preset`. The rvc slashing
database and the remote-signer probe also use the preset pair.

`rvc-signer` uses the same rule (`ForkScheduleConfig::with_preset_gloas`,
`crates/vc/rvc-config/src/sections/fork_schedule.rs`) for the Gloas epoch of its
slashing database. Its network is `--network` or `[signer] network`
(default `mainnet`). On Hoodi and Sepolia, a signer without `[fork_schedule]`
rejects a None==None attestation from the Gloas epoch of the preset. A
`[fork_schedule]` value other than the preset value stops the start of the
signer with the same error. Without a network, the signer logs one warning at
start: `no network is set; rvc-signer assumes mainnet`. If the configured
genesis validators root, the root that the slashing database is pinned to, or
the root of an attestation or block record in it is the root of `hoodi`,
`holesky` or `sepolia`, the start fails and the error names the network to set.
A custom chain (a devnet) has no network name: it can start without one, and it
sets the Gloas epoch in `[fork_schedule]`. Without a network, the mainnet Gloas
pair applies only to the mainnet root or to no root, not to a custom root.

rvc loads the fork schedule one time, at boot. Set this table before the
Gloas epoch. You can set it before or after the BNs get the upgrade.

Startup reconciles the two sources (`crates/vc/rvc/src/startup.rs`
`reconcile_gloas_fork_schedule`, applied from `crates/vc/rvc/src/bootstrap/services.rs`):

- both unscheduled → start
- BN scheduled → both sources must supply the same epoch **and** version
- only the table scheduled, with an epoch after the current epoch → start, and
  sign with the pair of the table. The log line is `beacon nodes do not
  schedule Gloas yet; using <source>`. `<source>` is `[fork_schedule]`, or
  `the hoodi preset` / `the sepolia preset` when the table is empty and the
  preset supplies the pair.
- only the table scheduled, at or after its epoch → mismatch: the BNs missed
  the fork
- mismatch names `rvc-config` with the source of the local pair (for example
  `rvc-config (the sepolia preset)`) and `/eth/v1/config/spec`, plus both
  epoch and version values
- not opt-outable via `--allow-unsupported-fork`

Leaving the table unset while the BN has a real epoch is a fail-closed
mismatch. A Gloas epoch before the Fulu epoch of the BN, or with Fulu
unscheduled, also fails startup.

The shape of the table, with placeholder values. Do not copy these numbers.
Use the values of your network (Hoodi and Sepolia need no table, see [Hoodi and Sepolia](#hoodi-and-sepolia)):

```toml
[fork_schedule]
gloas_fork_epoch = 600000
gloas_fork_version = "0x07000000"
```

### Beacon nodes that get the upgrade while rvc runs

The admission re-check (one time each epoch, main and proposer pools) compares
each BN with the schedule of rvc (`classify_identity`,
`crates/vc/bn-manager/src/admission.rs`):

| The BN schedules | Before the Gloas epoch | From the Gloas epoch |
|------------------|------------------------|----------------------|
| The same Gloas epoch and version as the table | admitted | admitted |
| No Gloas | admitted | revoked |
| Another Gloas epoch or version | revoked | revoked |

A BN without Gloas is revoked at the first slot of the Gloas epoch, also when
the last re-check was before it. A task starts at the first re-check in the last
day before the Gloas epoch. At that slot (at once when the slot already
started during the re-check) it revokes each BN whose last re-check did not show the
Gloas pair, logs `beacon node did not schedule the fork that starts now; node
revoked`, and runs one re-check. From then on, a BN without Gloas cannot be
admitted again, also when the local clock is late.

Without the table and without a preset pair, a BN that starts to schedule a
fork is revoked, as before.
The log line tells you to put the new fork in `[fork_schedule]` and to restart
rvc. A revoked BN is admitted again at the first re-check that matches.

### Restart while only some beacon nodes have the upgrade

Startup needs the BNs to agree with each other
(`BnManager::agreed_spec_and_genesis_with_local_fork`,
`crates/vc/bn-manager/src/manager.rs`). The local Gloas pair (the table, or the
preset pair) goes into that agreement. Before the Gloas epoch, a BN with that
pair and a BN without Gloas agree, and both are admitted. rvc signs with the
pair, and the table of the section above applies to each BN. The log line is
`only some beacon nodes schedule the local Gloas pair`.

Startup fails with `beacon nodes disagree on the fork schedule` when:

- a BN schedules another Gloas epoch or version
- there is no local Gloas pair, and only some BNs schedule Gloas
- the Gloas epoch has started, and a BN does not schedule Gloas

### Hoodi and Sepolia

The presets hold these pairs. You do not need `[fork_schedule]`.

| Network | Gloas epoch | Version | Source |
|---------|-------------|---------|--------|
| Hoodi | 143616 (2026-12-15 19:12:24 UTC) | `0x80000910` | eth-clients/hoodi `metadata/config.yaml` at `615af5e5` |
| Sepolia | 353024 | `0x90000076` | eth-clients/sepolia `metadata/config.yaml` at `ddd2eb06` |

On Hoodi, a table with the same values is also correct:

```toml
[fork_schedule]
gloas_fork_epoch = 143616
gloas_fork_version = "0x80000910"
```

### `[timing]` — six Gloas `*_DUE_BPS*` keys

TOML only (`crates/vc/rvc-config/src/sections/timing.rs`). Unknown keys under the
table fail startup and name the key. Values are basis points of the slot
duration. Deadline milliseconds are `bps * slot_duration_ms / 10000`.

These six keys are the Gloas set. Copy them from the network config's BN spec
spellings (the four `*_DUE_BPS_GLOAS` keys plus `PAYLOAD_DUE_BPS` /
`PAYLOAD_ATTESTATION_DUE_BPS`). Do not assume the defaults match a given
devnet. Pre-Gloas `ATTESTATION_DUE_BPS` / `AGGREGATE_DUE_BPS` are a different
pair and stay on the pre-Gloas TOML keys.

| TOML key | Default | BN spec spelling | On a 12000 ms slot |
|----------|---------|------------------|--------------------|
| `attestation_due_bps_gloas` | 2500 | `ATTESTATION_DUE_BPS_GLOAS` | 3000 ms |
| `aggregate_due_bps_gloas` | 5000 | `AGGREGATE_DUE_BPS_GLOAS` | 6000 ms |
| `sync_message_due_bps_gloas` | 2500 | `SYNC_MESSAGE_DUE_BPS_GLOAS` | 3000 ms |
| `contribution_due_bps_gloas` | 5000 | `CONTRIBUTION_DUE_BPS_GLOAS` | 6000 ms |
| `payload_due_bps` | 5000 | `PAYLOAD_DUE_BPS` | 6000 ms |
| `payload_attestation_due_bps` | 7500 | `PAYLOAD_ATTESTATION_DUE_BPS` | 9000 ms |

Pre-Gloas `attestation_due_bps` / `aggregate_due_bps` stay 3333 / 6667 (3999 ms
/ 8000 ms on a 12 s slot). Some devnets set `aggregate_due_bps_gloas = 6667`.

Runtime selection is `DeadlineSchedule::for_fork` (`crates/vc/timing/src/clock.rs`):
`>= Gloas` takes the Gloas set, built from these six keys in
`crates/vc/rvc/src/config/builder.rs`. A TOML-only change moves the deadline
without a rebuild.

Phase order is validated at startup: Gloas attestation ≤ aggregate ≤ payload
attestation. A reversal names the offending key.

```toml
[timing]
attestation_due_bps = 3333
aggregate_due_bps = 6667
attestation_due_bps_gloas = 2500
aggregate_due_bps_gloas = 5000
sync_message_due_bps_gloas = 2500
contribution_due_bps_gloas = 5000
payload_due_bps = 5000
payload_attestation_due_bps = 7500
```

---

## `SECONDS_PER_SLOT` → `SLOT_DURATION_MS`

Slot duration is read from the BN `/eth/v1/config/spec` map
(`crates/vc/beacon/src/types.rs` `parse_slot_duration_ms`):

| Spec key | Unit | How rvc uses it |
|----------|------|-----------------|
| `SLOT_DURATION_MS` | milliseconds | used as-is |
| `SECONDS_PER_SLOT` | seconds | converted as `seconds * 1000` |

Exactly one key is sufficient. Both may be present during a deprecation window
and are accepted when they agree exactly (`12` and `12000` is fine; `12` and
`13000` is a parse error naming both keys and both values). Neither key is a
parse error naming both. Extra keys such as `INTERVALS_PER_SLOT` are ignored.

Gloas networks publish `SLOT_DURATION_MS`. A BN that still only ships
`SECONDS_PER_SLOT` keeps working. Do not hard-code 12 s.

`scripts/validator_perf.py` is **not** the same parser. It prefers
`SLOT_DURATION_MS` when that key is present and falls back to
`SECONDS_PER_SLOT` only when ms is absent; it does not require the two keys
to agree. Use rvc's must-agree rule for the validator client, and see
[validator-perf.md](validator-perf.md) for the estimator.

---

## `network = "custom"` devnet fragment

The presets (`mainnet`, `hoodi`, `holesky`, `sepolia`) hold the forks up to
Fulu. The `hoodi` and `sepolia` presets also hold Gloas. On `mainnet` and
`holesky`, set `[fork_schedule]` as above when the network schedules Gloas. At
startup, a BN that changes a fork of the preset, or that schedules another
Gloas pair than the preset, fails the boot check. At run time, such a BN is
revoked. A Glamsterdam / Gloas devnet is
`network = "custom"` plus genesis overrides.

`scripts/devnet_preflight.py` emits the genesis fragment after it has
cross-checked the network-config file against every BN `/eth/v1/config/spec`
and `/eth/v1/beacon/genesis`. Paste that fragment, then add `[fork_schedule]`
and `[timing]` from the same network config:

```toml
network = "custom"
genesis_time = 1606824023
genesis_validators_root = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"

[fork_schedule]
gloas_fork_epoch = 600000
gloas_fork_version = "0x07000000"

[timing]
attestation_due_bps_gloas = 2500
aggregate_due_bps_gloas = 5000
sync_message_due_bps_gloas = 2500
contribution_due_bps_gloas = 5000
payload_due_bps = 5000
payload_attestation_due_bps = 7500
```

The numeric values above are placeholders. Substitute the epoch, version, genesis
pair, and the six Gloas deadline keys (`*_DUE_BPS_GLOAS` plus `PAYLOAD_DUE_BPS` /
`PAYLOAD_ATTESTATION_DUE_BPS`) from the network's own
`network-configs/<devnet>/metadata/config.yaml`. Do not copy a number from this
file onto a live net.

---

## Rollback

The rehearsal on a local test chain is done (#329). Its report is
`plan/glamsterdam-2026-09-05/devnet/rollback-rehearsal.md`. It has the steps of
a rollback and the limits of the test.

- **Before and after the activation, `v0.9.0` works.** It loses about two thirds
  of the sync committee messages, because it has the defect #1107.
- **`v0.7.0` is not a rollback target.** Before the activation it proposes no
  block. After the activation it does not start, and its exit code is 1.
- **`--allow-unsupported-fork` is not a rollback workaround.** With it, the
  beacon node refuses the signatures of the old release.
- **Keep the slashing database.** Start the old release with the same file, and
  never run two instances with the same keys.

`v0.8.0` was not tested.

These legs are still open:

- Local keys, 100 epochs after the activation (#327)
- Remote signer and DVT (#328)

---

## Remote-signer gap

**No minimum remote-signer version is writable.** Consensys Web3Signer has no
Gloas sign types through 26.7.0 (the last version this note is allowed to
name). There is no later Web3Signer release in this document, and none should
be invented.

Consequences:

- Do not point rvc at a third-party Web3Signer for Gloas PTC, proposer
  preferences, builder-request auth, or Gloas block/aggregate duties and
  expect them to sign.
- The in-tree signer is `bin/rvc-signer` (`crates/vc/signer-server`). Gloas
  block, aggregate, and self-build envelope duties run over gRPC. The
  Web3Signer HTTP wire for those Gloas types is deferred; an HTTP signer
  without the types must reject them rather than mis-sign.
- PTC (`PAYLOAD_ATTESTATION`) and proposer preferences may run over either
  transport on `rvc-signer`. That is not a Web3Signer capability claim.
- A signer that lags the Gloas types is a fail-closed rejection (named type /
  version), not a silent fallback. The live DVT run that must show this is still
  open (#328).

If you need remote signing on a Gloas-scheduled network, run `rvc-signer` at
the same commit as the validator client. There is no third-party version
string to put in a runbook.

---

## See also

- [running-guide.md](running-guide.md) — `[timing]` defaults and CLI
- [forks.md](forks.md) — Gloas dispatch sites and the `Electra..Gloas` EIP-7549 guard
- [gloas-observability.md](gloas-observability.md) — pre-fork alerts and dashboard panels
- [gloas-fork-hazard-audit.md](gloas-fork-hazard-audit.md) — class inventory
- [validator-perf.md](validator-perf.md) — `SLOT_DURATION_MS` in the estimator
- [web3signer-http-api.md](web3signer-http-api.md) — in-tree HTTP signer (not Consensys Web3Signer Gloas support)
